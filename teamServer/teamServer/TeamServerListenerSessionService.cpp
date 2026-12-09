#include "TeamServerListenerSessionService.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <chrono>
#include <charconv>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <ctime>
#include <iomanip>
#include <memory>
#include <openssl/md5.h>
#include <random>
#include <sstream>
#include <thread>
#include <unordered_set>

#include "listener/ListenerDns.hpp"
#include "listener/ListenerHttp.hpp"
#include "listener/ListenerTcp.hpp"
#ifdef C2_ENABLE_GITHUB_TRANSPORT
#include "listener/ListenerGithub.hpp"
#endif

namespace
{
std::string generateUUID8()
{
    const char charset[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    const size_t length = 8;
    std::random_device rd;
    std::mt19937 generator(rd());
    std::uniform_int_distribution<> distribution(0, sizeof(charset) - 2);

    std::string uuid;
    for (size_t i = 0; i < length; ++i)
    {
        uuid += charset[distribution(generator)];
    }
    return uuid;
}

std::string computeBufferMd5(const std::string& buffer)
{
    if (buffer.empty())
        return "";

    unsigned char result[MD5_DIGEST_LENGTH];
    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, buffer.data(), buffer.size());
    MD5_Final(result, &ctx);

    std::ostringstream oss;
    for (int i = 0; i < MD5_DIGEST_LENGTH; ++i)
        oss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(result[i]);

    return oss.str();
}

std::string toLower(std::string value)
{
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c)
    {
        return static_cast<char>(std::tolower(c));
    });
    return value;
}

bool isTcpBoundListenerType(const std::string& type)
{
    return type == ListenerHttpType || type == ListenerHttpsType || type == ListenerTcpType;
}

bool isValidIpAddress(const std::string& ip)
{
    in_addr ipv4 {};
    in6_addr ipv6 {};
    return ::inet_pton(AF_INET, ip.c_str(), &ipv4) == 1 ||
        ::inet_pton(AF_INET6, ip.c_str(), &ipv6) == 1;
}

bool isAsciiAlphanumeric(unsigned char ch)
{
    return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9');
}

bool isValidDomain(std::string domain)
{
    if (!domain.empty() && domain.back() == '.')
        domain.pop_back();
    if (domain.empty() || domain.size() > 253)
        return false;

    std::size_t start = 0;
    do
    {
        const auto end = domain.find('.', start);
        const auto length = (end == std::string::npos ? domain.size() : end) - start;
        if (length == 0 || length > 63 ||
            !isAsciiAlphanumeric(static_cast<unsigned char>(domain[start])) ||
            !isAsciiAlphanumeric(static_cast<unsigned char>(domain[start + length - 1])))
            return false;
        for (std::size_t index = start; index < start + length; ++index)
        {
            const unsigned char ch = static_cast<unsigned char>(domain[index]);
            if (!isAsciiAlphanumeric(ch) && ch != '-')
                return false;
        }
        if (end == std::string::npos)
            break;
        start = end + 1;
    } while (true);
    return true;
}

bool isValidGithubProject(const std::string& project)
{
    if (project.empty() || std::count(project.begin(), project.end(), '/') > 1)
        return false;
    std::size_t start = 0;
    do
    {
        const auto end = project.find('/', start);
        const auto length = (end == std::string::npos ? project.size() : end) - start;
        if (length == 0 || !isAsciiAlphanumeric(static_cast<unsigned char>(project[start])))
            return false;
        for (std::size_t index = start; index < start + length; ++index)
        {
            const unsigned char ch = static_cast<unsigned char>(project[index]);
            if (!isAsciiAlphanumeric(ch) && ch != '_' && ch != '.' && ch != '-')
                return false;
        }
        if (end == std::string::npos)
            break;
        start = end + 1;
    } while (true);
    return true;
}

std::string validateListenerRequest(const teamserverapi::Listener& listener)
{
    const std::string& type = listener.type();
    if (isTcpBoundListenerType(type))
    {
        if (listener.ip().empty())
            return "IP is required.";
        if (!isValidIpAddress(listener.ip()))
            return "IP must be a valid IPv4 or IPv6 address.";
    }
    else if (type == ListenerDnsType)
    {
        if (!isValidDomain(listener.domain()))
            return "Domain must be a valid DNS name.";
    }
    else if (type == ListenerGithubType)
    {
        if (listener.project().empty())
            return "GitHub project is required.";
        if (!isValidGithubProject(listener.project()))
            return "GitHub project must use a simple name or owner/repo.";
        if (listener.token().empty())
            return "GitHub token is required.";
        return {};
    }
    else
    {
        return "Unknown listener type.";
    }

    if (listener.port() < 1 || listener.port() > 65535)
        return "Port must be a number between 1 and 65535.";
    return {};
}

teamserverapi::ListenerState primaryListenerState(const Listener& listener)
{
    if (listener.isRunning())
        return teamserverapi::LISTENER_STATE_RUNNING;
    if (listener.getState() == Listener::State::Stopping)
        return teamserverapi::LISTENER_STATE_STOPPING;
    if (listener.getType() == ListenerGithubType)
        return teamserverapi::LISTENER_STATE_UNSPECIFIED;
    return teamserverapi::LISTENER_STATE_FAILED;
}

constexpr auto ChildStopTimeout = std::chrono::seconds(30);
constexpr auto ChildListenerStaleAfter = std::chrono::seconds(30);

bool parseChildTcpPort(const std::string& value, int& port)
{
    const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), port);
    return error == std::errc{} && end == value.data() + value.size()
        && port >= 1 && port <= 65535;
}

std::shared_ptr<Listener> findTcpPortConflict(
    const std::vector<std::shared_ptr<Listener>>& listeners,
    const std::string& type,
    int port)
{
    if (!isTcpBoundListenerType(type))
        return nullptr;

    const std::string portText = std::to_string(port);
    auto object = std::find_if(
        listeners.begin(),
        listeners.end(),
        [&](const std::shared_ptr<Listener>& obj)
        {
            return obj &&
                isTcpBoundListenerType(obj->getType()) &&
                obj->getParam2() == portText;
        });

    if (object == listeners.end())
        return nullptr;
    return *object;
}

std::string currentUtcTimestamp()
{
    const auto now = std::chrono::system_clock::now();
    const std::time_t nowTime = std::chrono::system_clock::to_time_t(now);
    std::tm utcTime {};
#ifdef _WIN32
    gmtime_s(&utcTime, &nowTime);
#else
    gmtime_r(&nowTime, &utcTime);
#endif
    std::ostringstream output;
    output << std::put_time(&utcTime, "%Y-%m-%dT%H:%M:%SZ");
    return output.str();
}

std::string basename(std::string value)
{
    const auto slash = value.find_last_of("/\\");
    if (slash != std::string::npos)
        value = value.substr(slash + 1);
    return value;
}

std::string stripExtension(std::string value)
{
    const auto dot = value.find_last_of('.');
    if (dot != std::string::npos)
        value = value.substr(0, dot);
    return value;
}

std::vector<std::string> splitCommandLine(const std::string& input)
{
    std::vector<std::string> parts;
    std::string current;
    char quote = '\0';
    for (char c : input)
    {
        if ((c == '\'' || c == '"') && quote == '\0')
        {
            quote = c;
            continue;
        }
        if (quote != '\0' && c == quote)
        {
            quote = '\0';
            continue;
        }
        if (quote == '\0' && std::isspace(static_cast<unsigned char>(c)))
        {
            if (!current.empty())
            {
                parts.push_back(current);
                current.clear();
            }
            continue;
        }
        current += c;
    }
    if (!current.empty())
        parts.push_back(current);
    return parts;
}
teamserverapi::SessionState toApiSessionState(Session::LifecycleState state)
{
    switch (state)
    {
    case Session::LifecycleState::Running: return teamserverapi::SESSION_STATE_RUNNING;
    case Session::LifecycleState::Stopping: return teamserverapi::SESSION_STATE_STOPPING;
    case Session::LifecycleState::StopFailed: return teamserverapi::SESSION_STATE_STOP_FAILED;
    case Session::LifecycleState::Stopped: return teamserverapi::SESSION_STATE_STOPPED;
    }
    return teamserverapi::SESSION_STATE_UNSPECIFIED;
}
} // namespace

TeamServerListenerSessionService::TeamServerListenerSessionService(
    std::shared_ptr<spdlog::logger> logger,
    const nlohmann::json& config,
    std::vector<std::shared_ptr<Listener>>& listeners,
    std::vector<std::unique_ptr<ModuleCmd>>& moduleCmd,
    CommonCommands& commonCommands,
    std::vector<BeaconCommandContext>& sentCommands,
    std::shared_ptr<TeamServerFileArtifactService> fileArtifactService,
    PrepMsgCallback prepMsg,
    std::shared_mutex* listenersMutex)
    : m_logger(std::move(logger)),
      m_config(config),
      m_listeners(listeners),
      m_listenersMutex(listenersMutex ? listenersMutex : &m_localListenersMutex),
      m_moduleCmd(moduleCmd),
      m_commonCommands(commonCommands),
      m_sentCommands(sentCommands),
      m_fileArtifactService(std::move(fileArtifactService)),
      m_prepMsg(std::move(prepMsg))
{
}

std::vector<std::shared_ptr<Listener>> TeamServerListenerSessionService::listenerSnapshot() const
{
    std::shared_lock<std::shared_mutex> lock(*m_listenersMutex);
    return m_listeners;
}

std::string TeamServerListenerSessionService::resolveActiveListenerHash(
    const std::vector<std::shared_ptr<Listener>>& listeners,
    const std::string& beaconHash,
    const std::string& requestedListenerHash,
    bool& ambiguous) const
{
    ambiguous = false;
    if (beaconHash.empty())
        return {};

    std::string fallback;
    bool requestedRouteStopped = false;
    for (const auto& listener : listeners)
    {
        if (!listener || !listener->isRunning())
            continue;
        for (const auto& session : listener->getSessionsSnapshot())
        {
            if (!session || session->getBeaconHash() != beaconHash)
                continue;
            const std::string route = session->getListenerHash();
            if (session->isSessionKilled())
            {
                requestedRouteStopped |= route == requestedListenerHash;
                continue;
            }
            if (!isListenerReachable(listener, route))
                continue;
            if (route == requestedListenerHash)
            {
                ambiguous = false;
                return route;
            }
            if (!fallback.empty() && fallback != route)
                ambiguous = true;
            fallback = route;
        }
    }
    if (ambiguous)
        return {};
    return fallback.empty() && requestedRouteStopped ? requestedListenerHash : fallback;
}

bool TeamServerListenerSessionService::isListenerReachable(
    const std::shared_ptr<Listener>& primary,
    const std::string& listenerHash) const
{
    if (!primary || !primary->isRunning())
        return false;
    if (primary->getListenerHash() == listenerHash)
        return true;
    const auto now = std::chrono::steady_clock::now();
    for (const auto& session : primary->getSessionsSnapshot())
    {
        if (!session || !session->recentlySeen(now, ChildListenerStaleAfter))
            continue;
        for (const auto& child : session->getListener())
            if (child.getListenerHash() == listenerHash &&
                child.recentlySeen(now, ChildListenerStaleAfter))
                return true;
    }
    return false;
}

void TeamServerListenerSessionService::setJobResultHandler(
    std::function<void(const teamserverapi::CommandResult&)> handler)
{
    m_jobResultHandler = std::move(handler);
}

void TeamServerListenerSessionService::setJobQueueHandler(Listener::TaskQueueObserver handler)
{
    m_jobQueueHandler = std::move(handler);
}

void TeamServerListenerSessionService::markInventoryUnknownForBeacons(
    const std::vector<std::string>& beaconHashes)
{
    std::lock_guard<std::mutex> lock(m_loadedModulesMutex);
    m_unknownInventoryBeacons.insert(beaconHashes.begin(), beaconHashes.end());
}

std::string TeamServerListenerSessionService::moduleInventoryState(const std::string& beaconHash) const
{
    {
        std::lock_guard<std::mutex> lock(m_loadedModulesMutex);
        if (m_unknownInventoryBeacons.count(beaconHash)) return "unknown";
    }
    for (const auto& listener : listenerSnapshot())
    {
        if (!listener) continue;
        for (const auto& session : listener->getSessionsSnapshot())
            if (session && session->getBeaconHash() == beaconHash)
                return "known";
    }
    return "unknown";
}

grpc::Status TeamServerListenerSessionService::streamListeners(const TeamServerListenerSessionService::ListenerEmitter& emit)
{
    m_logger->trace("ListListeners");
    auto listeners = listenerSnapshot();
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> pendingChildStops;
    {
        std::lock_guard<std::mutex> lock(m_pendingChildStopsMutex);
        pendingChildStops = m_pendingChildStops;
    }
    std::unordered_set<std::string> visibleChildHashes;
    const auto now = std::chrono::steady_clock::now();

    for (size_t i = 0; i < listeners.size(); i++)
    {
        teamserverapi::Listener listener;
        listener.set_listener_hash(listeners[i]->getListenerHash());
        listener.set_state(primaryListenerState(*listeners[i]));

        std::string type = listeners[i]->getType();
        listener.set_type(type);
        if (type == ListenerHttpType || type == ListenerHttpsType || type == ListenerTcpType)
        {
            listener.set_ip(listeners[i]->getParam1());
            listener.set_port(std::stoi(listeners[i]->getParam2()));
        }
        else if (type == ListenerSmbType)
        {
            listener.set_ip(listeners[i]->getParam1());
            listener.set_domain(listeners[i]->getParam2());
        }
        else if (type == ListenerGithubType)
        {
            listener.set_project(listeners[i]->getParam1());
        }
        else if (type == ListenerDnsType)
        {
            listener.set_domain(listeners[i]->getParam1());
            listener.set_port(std::stoi(listeners[i]->getParam2()));
        }
        listener.set_session_count(static_cast<int32_t>(listeners[i]->getNumberOfSession()));

        if (!emit(listener))
            return grpc::Status::OK;

        int nbSession = static_cast<int>(listeners[i]->getNumberOfSession());
        for (int kk = 0; kk < nbSession; kk++)
        {
            std::shared_ptr<Session> session = listeners[i]->getSessionPtr(kk);
            if (!session || session->isSessionKilled())
                continue;

            const auto childListeners = session->getListener();
            for (auto it = childListeners.begin(); it != childListeners.end(); ++it)
            {
                m_logger->trace("|-> sessionListenerList {0} {1} {2}", it->getType(), it->getParam1(), it->getParam2());

                int childTcpPort = 0;
                if (it->getType() != ListenerTcpType && it->getType() != ListenerSmbType)
                {
                    m_logger->warn("Ignoring unknown child listener type for {}", it->getListenerHash());
                    continue;
                }
                if (it->getType() == ListenerTcpType &&
                    !parseChildTcpPort(it->getParam2(), childTcpPort))
                {
                    m_logger->warn("Ignoring invalid TCP child listener metadata for {}", it->getListenerHash());
                    continue;
                }

                teamserverapi::Listener childListener;
                childListener.set_listener_hash(it->getListenerHash());
                visibleChildHashes.insert(it->getListenerHash());
                const auto pendingStop = pendingChildStops.find(it->getListenerHash());
                childListener.set_state(!listeners[i]->isRunning()
                    ? teamserverapi::LISTENER_STATE_FAILED
                    : pendingStop == pendingChildStops.end()
                        ? session->recentlySeen(now, ChildListenerStaleAfter) &&
                          it->recentlySeen(now, ChildListenerStaleAfter)
                            ? teamserverapi::LISTENER_STATE_RUNNING
                            : teamserverapi::LISTENER_STATE_UNAVAILABLE
                        : now - pendingStop->second < ChildStopTimeout
                            ? teamserverapi::LISTENER_STATE_STOPPING
                            : teamserverapi::LISTENER_STATE_STOP_FAILED);
                childListener.set_beacon_hash(session->getBeaconHash());
                childListener.set_parent_listener_hash(session->getListenerHash());
                std::string childType = it->getType();
                childListener.set_type(childType);
                if (childType == ListenerTcpType)
                {
                    childListener.set_ip(it->getParam1());
                    childListener.set_port(childTcpPort);
                }
                else if (childType == ListenerSmbType)
                {
                    childListener.set_ip(it->getParam1());
                    childListener.set_domain(it->getParam2());
                }

                if (!emit(childListener))
                    return grpc::Status::OK;
            }
        }
    }

    {
        std::lock_guard<std::mutex> lock(m_pendingChildStopsMutex);
        for (auto it = m_pendingChildStops.begin(); it != m_pendingChildStops.end();)
        {
            if (visibleChildHashes.find(it->first) == visibleChildHashes.end())
                it = m_pendingChildStops.erase(it);
            else
                ++it;
        }
    }

    m_logger->trace("ListListeners end");
    return grpc::Status::OK;
}

grpc::Status TeamServerListenerSessionService::addListener(const teamserverapi::Listener& listenerToCreate, teamserverapi::OperationAck* response)
{
    m_logger->trace("AddListener");
    const std::string type = listenerToCreate.type();
    response->set_status(teamserverapi::KO);
    auto listeners = listenerSnapshot();

#ifndef C2_ENABLE_GITHUB_TRANSPORT
    if (type == ListenerGithubType)
    {
        response->set_message("GitHub transport is disabled in this build.");
        return grpc::Status::OK;
    }
#endif

    const std::string validationError = validateListenerRequest(listenerToCreate);
    if (!validationError.empty())
    {
        response->set_message(validationError);
        return grpc::Status::OK;
    }

    if (auto conflictingListener = findTcpPortConflict(listeners, type, listenerToCreate.port()))
    {
        m_logger->warn("Add listener failed: port {0} already used by {1} listener {2}",
            std::to_string(listenerToCreate.port()),
            conflictingListener->getType(),
            conflictingListener->getListenerHash());
        response->set_message(
            "Port " + std::to_string(listenerToCreate.port()) +
            " is already used by " + conflictingListener->getType() + " listener.");
        return grpc::Status::OK;
    }

    if (type == ListenerGithubType)
    {
        auto object = std::find_if(
            listeners.begin(),
            listeners.end(),
            [&](std::shared_ptr<Listener>& obj)
            {
                return obj->getType() == listenerToCreate.type() &&
                    obj->getParam1() == listenerToCreate.project() &&
                    obj->getParam2() == listenerToCreate.token();
            });

        if (object != listeners.end())
        {
            m_logger->warn("Add listener failed: Listener already exist");
            response->set_message("Listener already exists.");
            return grpc::Status::OK;
        }
    }
    else if (type == ListenerDnsType)
    {
        auto existingDns = std::find_if(
            listeners.begin(),
            listeners.end(),
            [&](std::shared_ptr<Listener>& obj)
            {
                return obj->getType() == ListenerDnsType &&
                    obj->getParam1() == listenerToCreate.domain() &&
                    obj->getParam2() == std::to_string(listenerToCreate.port());
            });

        if (existingDns != listeners.end())
        {
            m_logger->warn("Add listener failed: DNS listener already running on {0}:{1}",
                listenerToCreate.domain(),
                std::to_string(listenerToCreate.port()));
            response->set_message("DNS listener already exists.");
            return grpc::Status::OK;
        }
    }
    else
    {
        auto object = std::find_if(
            listeners.begin(),
            listeners.end(),
            [&](std::shared_ptr<Listener>& obj)
            {
                return obj->getType() == listenerToCreate.type() &&
                    obj->getParam1() == listenerToCreate.ip() &&
                    obj->getParam2() == std::to_string(listenerToCreate.port());
            });

        if (object != listeners.end())
        {
            m_logger->warn("Add listener failed: Listener already exist");
            response->set_message("Listener already exists.");
            return grpc::Status::OK;
        }
    }

    bool created = false;

    if (type == ListenerTcpType)
    {
        std::shared_ptr<ListenerTcp> listenerTcp = std::make_shared<ListenerTcp>(listenerToCreate.ip(), listenerToCreate.port(), m_config);
        listenerTcp->setIsPrimary();
        if (listenerTcp->init() > 0)
        {
            response->set_listener_hash(listenerTcp->getListenerHash());
            response->set_listener_state(teamserverapi::LISTENER_STATE_RUNNING);
            std::unique_lock<std::shared_mutex> lock(*m_listenersMutex);
            m_listeners.push_back(std::move(listenerTcp));
            created = true;
            m_logger->info("AddListener Tcp {0}:{1}", listenerToCreate.ip(), std::to_string(listenerToCreate.port()));
        }
        else
        {
            m_logger->error("Error: AddListener Tcp {0}:{1}", listenerToCreate.ip(), std::to_string(listenerToCreate.port()));
        }
    }
    else if (type == ListenerHttpType)
    {
        std::shared_ptr<ListenerHttp> listenerHttp = std::make_shared<ListenerHttp>(listenerToCreate.ip(), listenerToCreate.port(), m_config, false);
        listenerHttp->setIsPrimary();
        if (listenerHttp->init() > 0)
        {
            response->set_listener_hash(listenerHttp->getListenerHash());
            response->set_listener_state(teamserverapi::LISTENER_STATE_RUNNING);
            std::unique_lock<std::shared_mutex> lock(*m_listenersMutex);
            m_listeners.push_back(std::move(listenerHttp));
            created = true;
            m_logger->info("AddListener Http {0}:{1}", listenerToCreate.ip(), std::to_string(listenerToCreate.port()));
        }
        else
        {
            m_logger->error("Error: AddListener Http {0}:{1}", listenerToCreate.ip(), std::to_string(listenerToCreate.port()));
        }
    }
    else if (type == ListenerHttpsType)
    {
        std::shared_ptr<ListenerHttp> listenerHttps = std::make_shared<ListenerHttp>(listenerToCreate.ip(), listenerToCreate.port(), m_config, true);
        listenerHttps->setIsPrimary();
        if (listenerHttps->init() > 0)
        {
            response->set_listener_hash(listenerHttps->getListenerHash());
            response->set_listener_state(teamserverapi::LISTENER_STATE_RUNNING);
            std::unique_lock<std::shared_mutex> lock(*m_listenersMutex);
            m_listeners.push_back(std::move(listenerHttps));
            created = true;
            m_logger->info("AddListener Https {0}:{1}", listenerToCreate.ip(), std::to_string(listenerToCreate.port()));
        }
        else
        {
            m_logger->error("Error: AddListener Https {0}:{1}", listenerToCreate.ip(), std::to_string(listenerToCreate.port()));
        }
    }
    else if (type == ListenerGithubType)
    {
#ifdef C2_ENABLE_GITHUB_TRANSPORT
        std::shared_ptr<ListenerGithub> listenerGithub = std::make_shared<ListenerGithub>(listenerToCreate.project(), listenerToCreate.token(), m_config);
        listenerGithub->setIsPrimary();
        std::unique_lock<std::shared_mutex> lock(*m_listenersMutex);
        m_listeners.push_back(std::move(listenerGithub));
        created = true;
        response->set_listener_hash(m_listeners.back()->getListenerHash());
        response->set_listener_state(teamserverapi::LISTENER_STATE_UNSPECIFIED);
        m_logger->info("AddListener Github project {}", listenerToCreate.project());
#endif
    }
    else if (type == ListenerDnsType)
    {
        std::shared_ptr<ListenerDns> listenerDns = std::make_shared<ListenerDns>(listenerToCreate.domain(), listenerToCreate.port(), m_config);
        listenerDns->setIsPrimary();
        if (listenerDns->init() > 0)
        {
            response->set_listener_hash(listenerDns->getListenerHash());
            response->set_listener_state(teamserverapi::LISTENER_STATE_RUNNING);
            std::unique_lock<std::shared_mutex> lock(*m_listenersMutex);
            m_listeners.push_back(std::move(listenerDns));
            created = true;
            m_logger->info("AddListener Dns {0}:{1}", listenerToCreate.domain(), std::to_string(listenerToCreate.port()));
        }
        else
        {
            m_logger->error("Error: AddListener Dns {0}:{1}", listenerToCreate.domain(), std::to_string(listenerToCreate.port()));
        }
    }

    if (created)
    {
        response->set_status(teamserverapi::OK);
        response->set_message("Listener created.");
    }
    else if (response->message().empty())
    {
        response->set_message("Listener could not be created.");
    }

    m_logger->trace("AddListener end");
    return grpc::Status::OK;
}

grpc::Status TeamServerListenerSessionService::stopListener(const teamserverapi::ListenerSelector& listenerToStop, teamserverapi::OperationAck* response)
{
    m_logger->trace("StopListener");
    response->set_status(teamserverapi::KO);

    const std::string listenerHash = listenerToStop.listener_hash();
    bool removedPrimary = false;
    bool stopCommandSent = false;

    if (listenerHash.empty())
    {
        response->set_message("Listener hash is required.");
        return grpc::Status::OK;
    }

    bool stopAlreadyPending = false;
    {
        std::lock_guard<std::mutex> lock(m_pendingChildStopsMutex);
        const auto pending = m_pendingChildStops.find(listenerHash);
        stopAlreadyPending = pending != m_pendingChildStops.end() &&
            std::chrono::steady_clock::now() - pending->second < ChildStopTimeout;
    }
    if (stopAlreadyPending)
    {
        if (isListenerAlive(listenerHash))
        {
            response->set_status(teamserverapi::OK);
            response->set_message("Listener stop is already pending.");
            response->set_listener_hash(listenerHash);
            response->set_listener_state(teamserverapi::LISTENER_STATE_STOPPING);
            return grpc::Status::OK;
        }
        std::lock_guard<std::mutex> lock(m_pendingChildStopsMutex);
        m_pendingChildStops.erase(listenerHash);
    }

    {
        std::unique_lock<std::shared_mutex> lock(*m_listenersMutex);
        auto object = std::find_if(
            m_listeners.begin(), m_listeners.end(),
            [&](const std::shared_ptr<Listener>& obj)
            { return obj->getListenerHash() == listenerHash; });
        if (object != m_listeners.end())
        {
            m_listeners.erase(object);
            removedPrimary = true;
        }
    }

    const auto listeners = listenerSnapshot();
    for (size_t i = 0; i < listeners.size(); i++)
    {
        int nbSession = static_cast<int>(listeners[i]->getNumberOfSession());
        for (int kk = 0; kk < nbSession; kk++)
        {
            std::shared_ptr<Session> session = listeners[i]->getSessionPtr(kk);
            if (!session)
                continue;

            std::vector<SessionListener> sessionListener = session->getListener();
            for (size_t j = 0; j < sessionListener.size(); j++)
            {
                if (listenerHash == sessionListener[j].getListenerHash())
                {
                    std::string input = "listener stop " + sessionListener[j].getListenerHash();
                    std::string beaconHash = session->getBeaconHash();

                    C2Message c2Message;
                    int res = m_prepMsg(input, c2Message, true, "x64");
                    if (res != 0)
                    {
                        std::string hint = c2Message.returnvalue();
                        response->set_message(hint);
                        response->set_status(teamserverapi::KO);
                    }

                    if (!c2Message.instruction().empty())
                    {
                        const std::string commandId = generateUUID8();
                        c2Message.set_uuid(commandId);
                        if (!listeners[i]->queueTask(beaconHash, session->getListenerHash(), c2Message))
                            continue;

                        {
                            std::lock_guard<std::mutex> sentLock(m_sentCommandsMutex);
                            m_sentCommands.push_back(BeaconCommandContext{
                                commandId, beaconHash, session->getListenerHash(), input,
                                c2Message.instruction(), c2Message.outputfile(),
                            });
                        }
                        stopCommandSent = true;
                        {
                            std::lock_guard<std::mutex> lock(m_pendingChildStopsMutex);
                            m_pendingChildStops[listenerHash] = std::chrono::steady_clock::now();
                        }
                    }
                }
            }
        }
    }

    if (removedPrimary || stopCommandSent)
    {
        response->set_status(teamserverapi::OK);
        response->set_message("Listener stop requested.");
        response->set_listener_hash(listenerHash);
        response->set_listener_state(teamserverapi::LISTENER_STATE_STOPPING);
        m_logger->info("StopListener completed for {0} (primary removed: {1}, stop commands sent: {2})",
            listenerHash,
            removedPrimary ? "yes" : "no",
            stopCommandSent ? "yes" : "no");
    }
    else
    {
        response->set_message("Listener not found.");
        m_logger->warn("StopListener request ignored: listener {0} not found", listenerHash);
    }

    m_logger->trace("StopListener end");
    return grpc::Status::OK;
}

bool TeamServerListenerSessionService::isListenerAlive(const std::string& listenerHash) const
{
    m_logger->trace("isListenerAlive");
    const auto listeners = listenerSnapshot();

    for (size_t i = 0; i < listeners.size(); i++)
    {
        if (listeners[i]->getListenerHash() == listenerHash)
            return listeners[i]->isRunning();

        int nbSession = static_cast<int>(listeners[i]->getNumberOfSession());
        for (int kk = 0; kk < nbSession; kk++)
        {
            std::shared_ptr<Session> session = listeners[i]->getSessionPtr(kk);
            if (!session || session->isSessionKilled())
                continue;

            std::vector<SessionListener> sessionListenerList = session->getListener();
            for (size_t j = 0; j < sessionListenerList.size(); j++)
            {
                if (sessionListenerList[j].getListenerHash() == listenerHash)
                    return true;
            }
        }
    }

    m_logger->trace("isListenerAlive end");
    return false;
}

std::string TeamServerListenerSessionService::sessionModuleKey(const std::string& beaconHash) const
{
    return beaconHash;
}

std::string TeamServerListenerSessionService::canonicalModuleName(const std::string& value) const
{
    std::string name = stripExtension(basename(value));
    if (name.size() > 3 && toLower(name.substr(0, 3)) == "lib")
        name = name.substr(3);
    if (name.empty())
        return "";

    const std::string lowered = toLower(name);
    if (lowered == "printworkingdirectory")
        return "pwd";
    if (lowered == "changedirectory")
        return "cd";
    if (lowered == "listdirectory")
        return "ls";
    if (lowered == "listprocesses")
        return "ps";
    if (lowered == "ipconfig")
        return "ipConfig";
    if (lowered == "mkdir")
        return "mkDir";

    name[0] = static_cast<char>(std::tolower(static_cast<unsigned char>(name[0])));
    return name;
}

std::string TeamServerListenerSessionService::moduleNameFromLoadTask(const std::string& input, const C2Message& c2Message) const
{
    std::string moduleName = canonicalModuleName(c2Message.inputfile());
    if (!moduleName.empty())
        return moduleName;

    const std::vector<std::string> parts = splitCommandLine(input);
    if (parts.size() >= 2)
        return canonicalModuleName(parts[1]);
    return "";
}

std::string TeamServerListenerSessionService::moduleNameFromUnloadTask(const std::string& input, const C2Message& c2Message) const
{
    std::string moduleName = canonicalModuleName(c2Message.cmd());
    if (!moduleName.empty())
        return moduleName;

    const std::vector<std::string> parts = splitCommandLine(input);
    if (parts.size() >= 2)
        return canonicalModuleName(parts[1]);
    return "";
}

bool TeamServerListenerSessionService::hasActiveModule(
    const std::string& beaconHash,
    const std::string& moduleName,
    std::string& state) const
{
    std::lock_guard<std::mutex> lock(m_loadedModulesMutex);
    const auto beaconIt = m_loadedModulesByBeacon.find(sessionModuleKey(beaconHash));
    if (beaconIt == m_loadedModulesByBeacon.end())
        return false;

    const auto moduleIt = beaconIt->second.find(toLower(moduleName));
    if (moduleIt == beaconIt->second.end())
        return false;

    state = moduleIt->second.state;
    return state == "loading" || state == "loaded" || state == "unloading";
}

void TeamServerListenerSessionService::markModuleLoading(
    const std::string& beaconHash,
    const std::string& listenerHash,
    const std::string& moduleName,
    const std::string& commandId,
    const std::string& artifact)
{
    if (moduleName.empty())
        return;

    std::lock_guard<std::mutex> lock(m_loadedModulesMutex);
    BeaconModuleRecord record;
    record.beaconHash = beaconHash;
    record.listenerHash = listenerHash;
    record.name = moduleName;
    record.state = "loading";
    record.commandId = commandId;
    record.artifact = artifact;
    record.updatedAt = currentUtcTimestamp();
    m_loadedModulesByBeacon[sessionModuleKey(beaconHash)][toLower(moduleName)] = record;
}

void TeamServerListenerSessionService::markModuleUnloading(
    const std::string& beaconHash,
    const std::string& moduleName,
    const std::string& commandId)
{
    if (moduleName.empty())
        return;

    std::lock_guard<std::mutex> lock(m_loadedModulesMutex);
    auto beaconIt = m_loadedModulesByBeacon.find(sessionModuleKey(beaconHash));
    if (beaconIt == m_loadedModulesByBeacon.end())
        return;

    auto moduleIt = beaconIt->second.find(toLower(moduleName));
    if (moduleIt == beaconIt->second.end())
        return;

    moduleIt->second.state = "unloading";
    moduleIt->second.commandId = commandId;
    moduleIt->second.updatedAt = currentUtcTimestamp();
}

void TeamServerListenerSessionService::applyModuleResult(
    const std::string& beaconHash,
    const std::string& listenerHash,
    const std::string& commandId,
    const std::string& instruction,
    bool success)
{
    (void)instruction;
    std::lock_guard<std::mutex> lock(m_loadedModulesMutex);
    auto beaconIt = m_loadedModulesByBeacon.find(sessionModuleKey(beaconHash));
    if (beaconIt == m_loadedModulesByBeacon.end())
        return;

    for (auto moduleIt = beaconIt->second.begin(); moduleIt != beaconIt->second.end();)
    {
        BeaconModuleRecord& record = moduleIt->second;
        if (record.commandId != commandId)
        {
            ++moduleIt;
            continue;
        }

        record.listenerHash = listenerHash.empty() ? record.listenerHash : listenerHash;
        record.updatedAt = currentUtcTimestamp();
        if (record.state == "loading")
        {
            if (success)
            {
                record.state = "loaded";
                record.loadCount = std::max(1, record.loadCount + 1);
                ++moduleIt;
            }
            else
            {
                moduleIt = beaconIt->second.erase(moduleIt);
            }
        }
        else if (record.state == "unloading")
        {
            if (success)
                moduleIt = beaconIt->second.erase(moduleIt);
            else
            {
                record.state = "loaded";
                ++moduleIt;
            }
        }
        else
        {
            ++moduleIt;
        }
    }

    if (beaconIt->second.empty())
        m_loadedModulesByBeacon.erase(beaconIt);
}

grpc::Status TeamServerListenerSessionService::streamModulesForSession(
    const teamserverapi::SessionSelector& targetSession,
    const ModuleEmitter& emit) const
{
    std::lock_guard<std::mutex> lock(m_loadedModulesMutex);
    const std::string targetBeaconHash = targetSession.beacon_hash();
    const std::string targetListenerHash = targetSession.listener_hash();

    for (const auto& [beaconHash, modules] : m_loadedModulesByBeacon)
    {
        if (!targetBeaconHash.empty() && beaconHash != targetBeaconHash)
            continue;

        for (const auto& [_, module] : modules)
        {
            if (!targetListenerHash.empty() && module.listenerHash != targetListenerHash)
                continue;

            teamserverapi::LoadedModule response;
            response.mutable_session()->set_beacon_hash(module.beaconHash);
            response.mutable_session()->set_listener_hash(module.listenerHash);
            response.set_name(module.name);
            response.set_state(module.state);
            response.set_command_id(module.commandId);
            response.set_artifact(module.artifact);
            response.set_updated_at(module.updatedAt);
            response.set_load_count(module.loadCount);
            if (!emit(response))
                return grpc::Status::OK;
        }
    }

    return grpc::Status::OK;
}

grpc::Status TeamServerListenerSessionService::streamSessions(const TeamServerListenerSessionService::SessionEmitter& emit)
{
    m_logger->trace("ListSessions");
    const auto listeners = listenerSnapshot();

    for (size_t i = 0; i < listeners.size(); i++)
    {
        m_logger->trace("Listener {0}", listeners[i]->getListenerHash());

        int nbSession = static_cast<int>(listeners[i]->getNumberOfSession());
        for (int kk = 0; kk < nbSession; kk++)
        {
            std::shared_ptr<Session> session = listeners[i]->getSessionPtr(kk);
            if (!session)
                continue;

            teamserverapi::Session sessionTmp;
            sessionTmp.set_listener_hash(session->getListenerHash());
            sessionTmp.set_beacon_hash(session->getBeaconHash());
            sessionTmp.set_hostname(session->getHostname());
            sessionTmp.set_username(session->getUsername());
            sessionTmp.set_arch(session->getArch());
            sessionTmp.set_privilege(session->getPrivilege());
            sessionTmp.set_os(session->getOs());
            const std::string proofAge = session->getLastProofOfLife();
            sessionTmp.set_last_proof_of_life(proofAge);
            try
            {
                std::size_t consumed = 0;
                const double ageSeconds = std::stod(proofAge, &consumed);
                const auto observedAt = std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                if (consumed == proofAge.size() && std::isfinite(ageSeconds) && ageSeconds >= 0
                    && ageSeconds * 1000 <= static_cast<double>(observedAt))
                    sessionTmp.set_last_seen_at_ms(observedAt - static_cast<std::int64_t>(ageSeconds * 1000));
            }
            catch (const std::exception&) {}
            sessionTmp.set_killed(session->isSessionKilled());
            sessionTmp.set_internal_ips(session->getInternalIps());
            sessionTmp.set_process_id(session->getProcessId());
            sessionTmp.set_additional_information(session->getAdditionalInformation());
            const auto state = session->getLifecycleState();
            sessionTmp.set_state(toApiSessionState(state));

            if (listeners[i]->isRunning() &&
                (state == Session::LifecycleState::Stopped ||
                 state == Session::LifecycleState::StopFailed ||
                 isListenerAlive(session->getListenerHash())))
            {
                if (!emit(sessionTmp))
                    return grpc::Status::OK;
            }
        }
    }

    m_logger->trace("ListSessions end");
    return grpc::Status::OK;
}

grpc::Status TeamServerListenerSessionService::stopSession(const teamserverapi::SessionSelector& sessionToStop, teamserverapi::OperationAck* response)
{
    m_logger->trace("StopSession");
    response->set_status(teamserverapi::KO);

    const std::string beaconHash = sessionToStop.beacon_hash();
    const std::string requestedListenerHash = sessionToStop.listener_hash();
    const auto listeners = listenerSnapshot();
    bool ambiguous = false;
    const std::string listenerHash = resolveActiveListenerHash(
        listeners, beaconHash, requestedListenerHash, ambiguous);
    if (ambiguous)
    {
        response->set_message("Multiple active routes for this beacon; refresh and select a listener.");
        return grpc::Status::OK;
    }
    if (!listenerHash.empty() && listenerHash != requestedListenerHash)
        m_logger->info("StopSession rerouted beacon {} from listener {} to {}", beaconHash, requestedListenerHash, listenerHash);

    if (beaconHash.size() == SizeBeaconHash)
    {
        for (size_t i = 0; i < listeners.size(); i++)
        {
            if (listeners[i]->isSessionExist(beaconHash, listenerHash))
            {
                const auto session = listeners[i]->getSessionPtr(beaconHash, listenerHash);
                if (!session)
                    continue;
                if (!isListenerReachable(listeners[i], listenerHash) &&
                    session->getLifecycleState() != Session::LifecycleState::Stopped)
                    continue;
                response->set_session_beacon_hash(beaconHash);
                response->set_session_listener_hash(listenerHash);
                response->set_session_state(toApiSessionState(session->getLifecycleState()));
                if (session->getLifecycleState() == Session::LifecycleState::Stopping)
                {
                    response->set_message("Session stop already requested.");
                    return grpc::Status::OK;
                }
                if (session->getLifecycleState() == Session::LifecycleState::Stopped)
                {
                    response->set_message("Session is stopped.");
                    return grpc::Status::OK;
                }
                C2Message c2Message;
                int res = m_prepMsg(EndInstruction, c2Message, true, "x64");

                if (res != 0)
                {
                    std::string hint = c2Message.returnvalue();
                    response->set_message(hint);
                    response->set_status(teamserverapi::KO);
                    return grpc::Status::OK;
                }

                if (c2Message.instruction().empty())
                {
                    response->set_message("Stop command did not produce a beacon task.");
                    return grpc::Status::OK;
                }
                if (!listeners[i]->queueStopTaskIfSessionAlive(beaconHash, listenerHash, c2Message))
                {
                    response->set_message("Session stop could not be queued.");
                    return grpc::Status::OK;
                }

                response->set_status(teamserverapi::OK);
                response->set_message("Session stop command queued.");
                response->set_session_state(teamserverapi::SESSION_STATE_STOPPING);
                m_logger->info("StopSession command queued for beacon {0} on listener {1}", beaconHash, listenerHash);

                m_logger->trace("StopSession end");
                return grpc::Status::OK;
            }
        }
    }

    response->set_message("Session not found.");
    m_logger->warn("StopSession request ignored: session {0} on listener {1} not found", beaconHash, listenerHash);
    m_logger->trace("StopSession end");
    return grpc::Status::OK;
}

grpc::Status TeamServerListenerSessionService::sendSessionCommand(const teamserverapi::SessionCommandRequest& command, teamserverapi::CommandAck* response)
{
    m_logger->trace("SendSessionCommand");

    const std::string input = command.command();
    const std::string beaconHash = command.session().beacon_hash();
    const std::string requestedListenerHash = command.session().listener_hash();
    const std::string commandId = command.command_id().empty() ? generateUUID8() : command.command_id();

    response->set_status(teamserverapi::KO);
    response->set_command_id(commandId);

    if (input.empty())
    {
        response->set_message("Empty command.");
        m_logger->trace("SendSessionCommand end");
        return grpc::Status::OK;
    }
    const auto listeners = listenerSnapshot();
    bool ambiguous = false;
    const std::string listenerHash = resolveActiveListenerHash(
        listeners, beaconHash, requestedListenerHash, ambiguous);
    if (ambiguous)
    {
        response->set_message("Multiple active routes for this beacon; refresh and select a listener.");
        return grpc::Status::OK;
    }
    if (!listenerHash.empty() && listenerHash != requestedListenerHash)
        m_logger->info("Session command rerouted beacon {} from listener {} to {}", beaconHash, requestedListenerHash, listenerHash);

    for (size_t i = 0; i < listeners.size(); i++)
    {
        if (!listeners[i]->isSessionExist(beaconHash, listenerHash) ||
            !isListenerReachable(listeners[i], listenerHash))
            continue;

        std::shared_ptr<Session> session = listeners[i]->getSessionPtr(beaconHash, listenerHash);
        if (!session)
            continue;
        if (session->getLifecycleState() != Session::LifecycleState::Running)
        {
            response->set_message(session->isSessionKilled() ? "Session is stopped." : "Session stop in progress.");
            return grpc::Status::OK;
        }
        bool isWindows = session->getOs() == "Windows";
        std::string windowsArch = session->getArch();

        C2Message c2Message;
        int res = m_prepMsg(input, c2Message, isWindows, windowsArch);

        m_logger->debug("SendSessionCommand {0} {1} {2}", beaconHash, c2Message.instruction(), c2Message.cmd());

        if (res != 0)
        {
            std::string hint = c2Message.returnvalue();
            response->set_message(hint);
            m_logger->debug("SendSessionCommand Fail prepMsg {0}", hint);
            m_logger->trace("SendSessionCommand end");
            return grpc::Status::OK;
        }

        if (c2Message.instruction().empty())
        {
            response->set_message("Command did not produce a beacon task.");
            m_logger->trace("SendSessionCommand end");
            return grpc::Status::OK;
        }

        const std::string instruction = c2Message.instruction();
        std::string moduleName;
        if (instruction == LoadC2ModuleCmd)
        {
            moduleName = moduleNameFromLoadTask(input, c2Message);
            std::string existingState;
            if (hasActiveModule(beaconHash, moduleName, existingState))
            {
                response->set_message("Module already tracked on this beacon: " + moduleName + " (" + existingState + ").");
                m_logger->debug("SendSessionCommand rejected duplicate module load {0} on beacon {1}", moduleName, beaconHash);
                m_logger->trace("SendSessionCommand end");
                return grpc::Status::OK;
            }
        }
        else if (instruction == UnloadC2ModuleCmd)
        {
            moduleName = moduleNameFromUnloadTask(input, c2Message);
        }

        const std::string& inputFile = c2Message.inputfile();
        const std::string& payload = c2Message.data();
        if (!inputFile.empty() && !payload.empty())
        {
            std::string md5 = computeBufferMd5(payload);
            m_logger->info("File attached to task: '{}' | size={} bytes | MD5={}", inputFile, payload.size(), md5);
        }

        c2Message.set_uuid(commandId);
        std::lock_guard<std::mutex> queueLock(m_commandQueueMutex);
        if (m_jobQueueHandler)
            listeners[i]->setTaskQueueObserver(m_jobQueueHandler);
        if (!listeners[i]->queueTaskIfSessionAlive(beaconHash, listenerHash, c2Message))
        {
            response->set_message("Session stop in progress.");
            return grpc::Status::OK;
        }
        m_logger->info("Queued command {} for beacon {} -> '{}'", commandId, beaconHash.substr(0, 8), input);

        if (instruction == LoadC2ModuleCmd)
            markModuleLoading(beaconHash, listenerHash, moduleName, commandId, c2Message.inputfile());
        else if (instruction == UnloadC2ModuleCmd)
            markModuleUnloading(beaconHash, moduleName, commandId);
        else if (instruction == "reversePortForward")
        {
            std::lock_guard<std::mutex> routeLock(m_recurringRoutesMutex);
            m_recurringRoutes[instruction] = {beaconHash, listenerHash};
        }

        {
            std::lock_guard<std::mutex> lock(m_sentCommandsMutex);
            m_sentCommands.push_back(BeaconCommandContext{
                commandId, beaconHash, listenerHash, input, instruction, c2Message.outputfile()});
        }

        response->set_status(teamserverapi::OK);
        response->set_resolved_listener_hash(listenerHash);
        m_logger->trace("SendSessionCommand end");
        return grpc::Status::OK;
    }

    response->set_message("Session not found.");
    m_logger->trace("SendSessionCommand end");
    return grpc::Status::OK;
}

bool TeamServerListenerSessionService::cancelQueuedCommand(
    const std::string& commandId, const std::string& beaconHash)
{
    if (commandId.empty() || beaconHash.empty())
        return false;
    std::lock_guard<std::mutex> queueLock(m_commandQueueMutex);
    for (const auto& listener : listenerSnapshot())
    {
        if (!listener)
            continue;
        for (const auto& session : listener->getSessionsSnapshot())
        {
            if (!session || session->getBeaconHash() != beaconHash
                || !session->cancelQueuedTask(commandId))
                continue;

            std::string instruction;
            {
                std::lock_guard<std::mutex> lock(m_sentCommandsMutex);
                const auto command = std::find_if(m_sentCommands.begin(), m_sentCommands.end(),
                    [&](const BeaconCommandContext& context)
                    { return context.commandId == commandId && context.beaconHash == beaconHash; });
                if (command != m_sentCommands.end())
                {
                    instruction = command->instruction;
                    m_sentCommands.erase(command);
                }
            }
            applyModuleResult(beaconHash, session->getListenerHash(), commandId, instruction, false);
            if (!instruction.empty())
            {
                std::lock_guard<std::mutex> lock(m_recurringRoutesMutex);
                const auto route = m_recurringRoutes.find(instruction);
                if (route != m_recurringRoutes.end()
                    && route->second.first == beaconHash
                    && route->second.second == session->getListenerHash())
                    m_recurringRoutes.erase(route);
            }
            return true;
        }
    }
    return false;
}

int TeamServerListenerSessionService::handleCmdResponse()
{
    m_logger->trace("handleCmdResponse");
    const auto listeners = listenerSnapshot();

    for (size_t i = 0; i < listeners.size(); i++)
    {
        int nbSession = static_cast<int>(listeners[i]->getNumberOfSession());
        for (int kk = 0; kk < nbSession; kk++)
        {
            std::shared_ptr<Session> session = listeners[i]->getSessionPtr(kk);
            if (!session)
                continue;

            std::string beaconHash = session->getBeaconHash();
            const std::string listenerHash = session->getListenerHash();
            C2Message c2Message = listeners[i]->getTaskResult(beaconHash, listenerHash);
            while (!c2Message.instruction().empty())
            {
                m_logger->trace("StreamSessionCommandResults {0} {1} {2}", beaconHash, c2Message.instruction(), c2Message.cmd());

                std::string instructionCmd = c2Message.instruction();
                std::string errorMsg;

                if (instructionCmd == ListenerPollCmd)
                {
                    m_logger->debug("beaconHash {0} {1}", beaconHash, c2Message.returnvalue());
                    c2Message = listeners[i]->getTaskResult(beaconHash, listenerHash);
                    continue;
                }

                for (auto it = m_moduleCmd.begin(); it != m_moduleCmd.end(); ++it)
                {
                    if (instructionCmd == (*it)->getName() || instructionCmd == std::to_string((*it)->getHash()))
                    {
                        (*it)->followUp(c2Message);
                        (*it)->errorCodeToMsg(c2Message, errorMsg);
                    }
                }

                std::string fileArtifactMessage;
                if (m_fileArtifactService)
                    m_fileArtifactService->handleCommandResult(c2Message, fileArtifactMessage);

                std::string ccInstructionString = m_commonCommands.translateCmdToInstruction(instructionCmd);
                for (int ii = 0; ii < m_commonCommands.getNumberOfCommand(); ii++)
                {
                    if (ccInstructionString == m_commonCommands.getCommand(ii))
                        m_commonCommands.errorCodeToMsg(c2Message, errorMsg);
                }
                if (c2Message.errorCode() > 0 &&
                    c2Message.data() == RouteFailureReportTag)
                    errorMsg = c2Message.returnvalue().empty()
                        ? "Child listener route unavailable." : c2Message.returnvalue();
                else if (c2Message.errorCode() > 0 && errorMsg.empty())
                    errorMsg = c2Message.returnvalue().empty() ? "Command failed." : c2Message.returnvalue();
                if (c2Message.errorCode() == ERROR_MODULE_NOT_FOUND
                    || c2Message.returnvalue() == CmdModuleNotFound)
                    errorMsg = "Error: Module not loaded";

                std::string commandId = c2Message.uuid();
                std::string listenerHash = session->getListenerHash();
                std::string commandLine = c2Message.cmd();
                std::string responseInstruction = instructionCmd;
                const std::string translatedInstruction = m_commonCommands.translateCmdToInstruction(instructionCmd);
                if (!translatedInstruction.empty())
                    responseInstruction = translatedInstruction;

                bool trackedCommand = false;
                bool keepCommandContext = false;
                {
                    std::lock_guard<std::mutex> lock(m_sentCommandsMutex);
                    auto sentCommand = std::find_if(
                        m_sentCommands.begin(), m_sentCommands.end(),
                        [&commandId, &c2Message, &beaconHash, &listenerHash](const BeaconCommandContext& context)
                        {
                            if (context.beaconHash != beaconHash || context.listenerHash != listenerHash)
                                return false;
                            if (!commandId.empty() && context.commandId == commandId)
                                return true;
                            return commandId.empty() && !c2Message.outputfile().empty() && !context.outputFile.empty()
                                && context.outputFile == c2Message.outputfile();
                        });
                    if (sentCommand != m_sentCommands.end())
                    {
                        trackedCommand = true;
                        commandId = sentCommand->commandId;
                        listenerHash = sentCommand->listenerHash;
                        commandLine = sentCommand->commandLine;
                        if (!sentCommand->instruction.empty()) responseInstruction = sentCommand->instruction;
                        keepCommandContext = m_fileArtifactService
                            && m_fileArtifactService->shouldKeepCommandContext(c2Message);
                        if (!keepCommandContext) m_sentCommands.erase(sentCommand);
                    }
                }

                if (trackedCommand)
                    applyModuleResult(beaconHash, listenerHash, commandId, responseInstruction,
                        errorMsg.empty() || (responseInstruction == LoadC2ModuleCmd
                            && c2Message.errorCode() == ERROR_MODULE_ALREADY_LOADED));

                if (keepCommandContext)
                {
                    c2Message = listeners[i]->getTaskResult(beaconHash, listenerHash);
                    continue;
                }

                teamserverapi::CommandResult commandResponseTmp;
                commandResponseTmp.set_status(errorMsg.empty() ? teamserverapi::OK : teamserverapi::KO);
                commandResponseTmp.mutable_session()->set_beacon_hash(beaconHash);
                commandResponseTmp.mutable_session()->set_listener_hash(listenerHash);
                commandResponseTmp.set_command_id(commandId);
                commandResponseTmp.set_instruction(responseInstruction);
                commandResponseTmp.set_command(commandLine);
                if (!errorMsg.empty())
                {
                    commandResponseTmp.set_message(errorMsg);
                    commandResponseTmp.set_output(errorMsg);
                    if (!m_jobResultHandler) throw std::runtime_error("Job result handler is not configured.");
                    m_jobResultHandler(commandResponseTmp);
                }
                else if (!c2Message.returnvalue().empty())
                {
                    commandResponseTmp.set_output(fileArtifactMessage.empty() ? c2Message.returnvalue() : fileArtifactMessage);
                    if (!m_jobResultHandler) throw std::runtime_error("Job result handler is not configured.");
                    m_jobResultHandler(commandResponseTmp);
                }
                else if (trackedCommand || !commandId.empty())
                {
                    commandResponseTmp.set_output("");
                    if (!m_jobResultHandler) throw std::runtime_error("Job result handler is not configured.");
                    m_jobResultHandler(commandResponseTmp);
                }
                else
                {
                    m_logger->debug("StreamSessionCommandResults no output");
                }

                c2Message = listeners[i]->getTaskResult(beaconHash, listenerHash);
            }
        }
        listeners[i]->pruneStoppedSessions();
    }

    // The implant emits reverse-forwarded bytes through recurringExec. Its
    // server-side peer must also be polled so replies can traverse the beacon.
    std::unordered_map<std::string, std::pair<std::string, std::string>> recurringRoutes;
    {
        std::lock_guard<std::mutex> routeLock(m_recurringRoutesMutex);
        recurringRoutes = m_recurringRoutes;
    }
    for (const auto& module : m_moduleCmd)
    {
        const auto route = recurringRoutes.find(module->getName());
        if (route == recurringRoutes.end())
            continue;
        const auto& [beaconHash, listenerHash] = route->second;
        for (int chunk = 0; chunk < 64; ++chunk)
        {
            C2Message response;
            if (module->recurringExec(response) != 1)
                break;
            // Implant module dispatch accepts the command name, while the
            // module's recurring output uses a numeric hash for responses.
            response.set_instruction(module->getName());
            bool queued = false;
            for (const auto& listener : listeners)
            {
                if (listener->isSessionExist(beaconHash, listenerHash))
                {
                    queued = listener->queueTaskIfSessionAlive(beaconHash, listenerHash, response);
                    break;
                }
            }
            if (!queued)
                m_logger->warn("Unable to queue recurring {} response for beacon {}", module->getName(), beaconHash);
        }
    }

    static const int responsePollMs = []
    {
        const char* configured = std::getenv("C2_RESPONSE_POLL_INTERVAL_MS");
        if (!configured)
            return 1000;
        const std::string value(configured);
        int interval = 0;
        const auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), interval);
        return error == std::errc{} && end == value.data() + value.size() && interval >= 0
            ? interval : 1000;
    }();
    if (responsePollMs > 0)
        std::this_thread::sleep_for(std::chrono::milliseconds(responsePollMs));
    else
        std::this_thread::yield();
    return 0;
}
