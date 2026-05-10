#pragma once

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

#include <torpp/control_client.hpp>
#include <torpp/socks5.hpp>

namespace torpp {

struct StartConfig {
    std::string tor_path = "tor";
    std::filesystem::path data_directory;
    std::filesystem::path temp_data_directory_base;
    bool retain_temp_data_directory = false;
    bool disable_cookie_auth = false;
    bool disable_eager_auth = false;
    bool enable_network = false;
    bool hush = true;
    bool auto_socks_port = true;
    std::optional<std::uint16_t> control_port;
    std::optional<std::filesystem::path> torrc_file;
    std::vector<std::string> extra_args;
    std::chrono::milliseconds startup_timeout = std::chrono::seconds(15);
    std::chrono::milliseconds command_timeout = std::chrono::seconds(10);
    std::string control_password;
};

class HiddenServiceIdentity {
public:
    HiddenServiceIdentity() = default;
    explicit HiddenServiceIdentity(std::string serialized_key);

    [[nodiscard]] const std::string& serialized_key() const noexcept;
    [[nodiscard]] bool empty() const noexcept;

    void save_to(const std::filesystem::path& path) const;
    static HiddenServiceIdentity load_from(const std::filesystem::path& path);

private:
    std::string serialized_key_;
};

struct OnionPortMapping {
    std::uint16_t virt_port = 0;
    std::string target;
};

struct OnionServiceConfig {
    std::vector<OnionPortMapping> port_mappings;
    std::optional<HiddenServiceIdentity> identity;
    std::vector<std::string> client_auth_v3;
    int max_streams = 0;
    bool discard_key = false;
    bool detach = false;
    bool non_anonymous = false;
    bool max_streams_close_circuit = false;
    bool wait_for_publication = true;
    std::chrono::milliseconds publication_timeout = std::chrono::minutes(3);
};

class OnionService {
public:
    OnionService() = default;
    OnionService(
        std::shared_ptr<ControlClient> control,
        std::string service_id,
        std::optional<HiddenServiceIdentity> identity,
        std::vector<OnionPortMapping> port_mappings);
    ~OnionService();

    OnionService(const OnionService&) = delete;
    OnionService& operator=(const OnionService&) = delete;
    OnionService(OnionService&& other) noexcept;
    OnionService& operator=(OnionService&& other) noexcept;

    [[nodiscard]] const std::string& id() const noexcept;
    [[nodiscard]] const std::optional<HiddenServiceIdentity>& identity() const noexcept;
    [[nodiscard]] const std::vector<OnionPortMapping>& port_mappings() const noexcept;
    [[nodiscard]] std::string address() const;
    [[nodiscard]] bool active() const noexcept;

    void save_identity(const std::filesystem::path& path) const;
    void close();

private:
    std::shared_ptr<ControlClient> control_;
    std::string service_id_;
    std::optional<HiddenServiceIdentity> identity_;
    std::vector<OnionPortMapping> port_mappings_;
    bool active_ = false;
};

class Tor {
public:
    Tor() = default;
    ~Tor();

    Tor(const Tor&) = delete;
    Tor& operator=(const Tor&) = delete;
    Tor(Tor&& other) noexcept;
    Tor& operator=(Tor&& other) noexcept;

    static Tor start(const StartConfig& config = {});

    [[nodiscard]] ControlClient& control();
    [[nodiscard]] const ControlClient& control() const;
    [[nodiscard]] const std::filesystem::path& data_directory() const noexcept;
    [[nodiscard]] std::optional<std::uint16_t> control_port() const noexcept;
    [[nodiscard]] int process_id() const noexcept;

    void enable_network(
        bool wait_for_bootstrap = true,
        std::chrono::milliseconds timeout = std::chrono::minutes(2));
    [[nodiscard]] std::optional<std::string> socks_listener() const;
    [[nodiscard]] Dialer dialer(const DialerConfig& config = {}) const;
    OnionService create_onion_service(const OnionServiceConfig& config);

    void close();

private:
    explicit Tor(std::shared_ptr<ControlClient> control);

    std::shared_ptr<ControlClient> control_;
    std::filesystem::path data_directory_;
    bool delete_data_directory_on_close_ = false;
    bool stop_process_on_close_ = false;
    int process_id_ = -1;
    std::optional<std::uint16_t> control_port_;
};

}  // namespace torpp
