#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <torpp/common.hpp>

namespace torpp {

struct ProtocolInfo {
    std::vector<std::string> auth_methods;
    std::optional<std::filesystem::path> cookie_file;
    std::optional<std::string> tor_version;

    [[nodiscard]] bool has_auth_method(std::string_view method) const;
};

struct AddOnionRequest {
    std::string key_blob = "NEW:ED25519-V3";
    std::vector<std::string> flags;
    int max_streams = 0;
    std::vector<std::pair<std::uint16_t, std::string>> ports;
    std::vector<std::string> client_auth_v3;
};

struct AddOnionResponse {
    std::string service_id;
    std::optional<std::string> private_key_blob;
    ControlReply raw_reply;
};

class ControlClient {
public:
    ControlClient();
    explicit ControlClient(std::chrono::milliseconds timeout);
    ~ControlClient();

    ControlClient(const ControlClient&) = delete;
    ControlClient& operator=(const ControlClient&) = delete;
    ControlClient(ControlClient&& other) noexcept;
    ControlClient& operator=(ControlClient&& other) noexcept;

    static ControlClient connect_tcp(
        const std::string& host,
        std::uint16_t port,
        std::chrono::milliseconds timeout = std::chrono::seconds(10));

    [[nodiscard]] bool connected() const noexcept;
    [[nodiscard]] bool authenticated() const noexcept;

    void close();
    void set_timeout(std::chrono::milliseconds timeout) noexcept;
    [[nodiscard]] std::chrono::milliseconds timeout() const noexcept;

    ControlReply send_command(const std::string& command);
    ProtocolInfo protocol_info();

    void authenticate(const std::string& password = "");
    void authenticate_null();
    void authenticate_password(const std::string& password);
    void authenticate_cookie(const std::filesystem::path& cookie_file);

    std::map<std::string, std::string> get_info(const std::vector<std::string>& keys);
    std::optional<std::string> get_info_single(const std::string& key);

    std::vector<KeyValue> get_conf(const std::vector<std::string>& keys);
    void set_conf(const std::vector<KeyValue>& entries);
    void reset_conf(const std::vector<KeyValue>& entries);
    void save_conf(bool force = false);
    void signal(const std::string& signal_name);

    void set_events(const std::vector<std::string>& event_codes, bool extended = true);
    std::optional<AsyncEvent> poll_event(std::chrono::milliseconds timeout);

    AddOnionResponse add_onion(const AddOnionRequest& request);
    void del_onion(const std::string& service_id);

private:
    int socket_fd_ = -1;
    bool authenticated_ = false;
    std::chrono::milliseconds timeout_;
    std::optional<ProtocolInfo> protocol_info_cache_;
    std::string read_buffer_;
    std::deque<AsyncEvent> pending_events_;
    mutable std::mutex mutex_;

    explicit ControlClient(int socket_fd, std::chrono::milliseconds timeout);

    void write_command_locked(const std::string& command);
    ControlReply read_reply_locked(std::chrono::milliseconds timeout);
    AsyncEvent make_event(const ControlReply& reply) const;
};

}  // namespace torpp
