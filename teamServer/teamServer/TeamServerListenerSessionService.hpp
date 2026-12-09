#pragma once

#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <grpcpp/support/status.h>

#include "TeamServerApi.pb.h"
#include "TeamServerCommandTracking.hpp"
#include "TeamServerFileArtifactService.hpp"
#include "listener/Listener.hpp"
#include "modules/ModuleCmd/CommonCommand.hpp"
#include "modules/ModuleCmd/ModuleCmd.hpp"
#include "nlohmann/json.hpp"
#include "spdlog/logger.h"

class TeamServerListenerSessionService
{
public:
    using PrepMsgCallback = std::function<int(const std::string&, C2Message&, bool, const std::string&)>;
    using ListenerEmitter = std::function<bool(const teamserverapi::Listener&)>;
    using SessionEmitter = std::function<bool(const teamserverapi::Session&)>;
    using ModuleEmitter = std::function<bool(const teamserverapi::LoadedModule&)>;

    TeamServerListenerSessionService(
        std::shared_ptr<spdlog::logger> logger,
        const nlohmann::json& config,
        std::vector<std::shared_ptr<Listener>>& listeners,
        std::vector<std::unique_ptr<ModuleCmd>>& moduleCmd,
        CommonCommands& commonCommands,
        std::vector<BeaconCommandContext>& sentCommands,
        std::shared_ptr<TeamServerFileArtifactService> fileArtifactService,
        PrepMsgCallback prepMsg,
        std::shared_mutex* listenersMutex = nullptr);

    grpc::Status streamListeners(const ListenerEmitter& emit);
    grpc::Status addListener(const teamserverapi::Listener& listenerToCreate, teamserverapi::OperationAck* response);
    grpc::Status stopListener(const teamserverapi::ListenerSelector& listenerToStop, teamserverapi::OperationAck* response);

    grpc::Status streamSessions(const SessionEmitter& emit);
    grpc::Status stopSession(const teamserverapi::SessionSelector& sessionToStop, teamserverapi::OperationAck* response);
    grpc::Status streamModulesForSession(const teamserverapi::SessionSelector& targetSession, const ModuleEmitter& emit) const;
    void markInventoryUnknownForBeacons(const std::vector<std::string>& beaconHashes);
    std::string moduleInventoryState(const std::string& beaconHash) const;
    grpc::Status sendSessionCommand(const teamserverapi::SessionCommandRequest& command, teamserverapi::CommandAck* response);
    bool cancelQueuedCommand(const std::string& commandId, const std::string& beaconHash);

    int handleCmdResponse();
    bool isListenerAlive(const std::string& listenerHash) const;
    void setJobResultHandler(std::function<void(const teamserverapi::CommandResult&)> handler);
    void setJobQueueHandler(Listener::TaskQueueObserver handler);

private:
    std::shared_ptr<spdlog::logger> m_logger;
    const nlohmann::json& m_config;
    std::vector<std::shared_ptr<Listener>>& m_listeners;
    mutable std::shared_mutex m_localListenersMutex;
    std::shared_mutex* m_listenersMutex;
    std::vector<std::shared_ptr<Listener>> listenerSnapshot() const;
    std::string resolveActiveListenerHash(
        const std::vector<std::shared_ptr<Listener>>& listeners,
        const std::string& beaconHash,
        const std::string& requestedListenerHash,
        bool& ambiguous) const;
    bool isListenerReachable(const std::shared_ptr<Listener>& primary,
                             const std::string& listenerHash) const;
    std::vector<std::unique_ptr<ModuleCmd>>& m_moduleCmd;
    CommonCommands& m_commonCommands;
    std::vector<BeaconCommandContext>& m_sentCommands;
    std::shared_ptr<TeamServerFileArtifactService> m_fileArtifactService;
    PrepMsgCallback m_prepMsg;
    std::function<void(const teamserverapi::CommandResult&)> m_jobResultHandler;
    Listener::TaskQueueObserver m_jobQueueHandler;
    mutable std::mutex m_commandQueueMutex;
    mutable std::mutex m_sentCommandsMutex;
    mutable std::mutex m_pendingChildStopsMutex;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> m_pendingChildStops;

    struct BeaconModuleRecord
    {
        std::string beaconHash;
        std::string listenerHash;
        std::string name;
        std::string state;
        std::string commandId;
        std::string artifact;
        std::string updatedAt;
        int loadCount = 0;
    };

    std::string sessionModuleKey(const std::string& beaconHash) const;
    std::string canonicalModuleName(const std::string& value) const;
    std::string moduleNameFromLoadTask(const std::string& input, const C2Message& c2Message) const;
    std::string moduleNameFromUnloadTask(const std::string& input, const C2Message& c2Message) const;
    bool hasActiveModule(const std::string& beaconHash, const std::string& moduleName, std::string& state) const;
    void markModuleLoading(
        const std::string& beaconHash,
        const std::string& listenerHash,
        const std::string& moduleName,
        const std::string& commandId,
        const std::string& artifact);
    void markModuleUnloading(const std::string& beaconHash, const std::string& moduleName, const std::string& commandId);
    void applyModuleResult(
        const std::string& beaconHash,
        const std::string& listenerHash,
        const std::string& commandId,
        const std::string& instruction,
        bool success);

    mutable std::mutex m_loadedModulesMutex;
    std::unordered_map<std::string, std::unordered_map<std::string, BeaconModuleRecord>> m_loadedModulesByBeacon;
    std::unordered_set<std::string> m_unknownInventoryBeacons;
    // Server-side recurring module output needs an explicit return route.
    mutable std::mutex m_recurringRoutesMutex;
    std::unordered_map<std::string, std::pair<std::string, std::string>> m_recurringRoutes;
};
