#include <torpp/tor.hpp>

#include <csignal>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <thread>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "detail.hpp"

namespace torpp {

namespace {

std::filesystem::path make_temp_directory(const std::filesystem::path& base) {
    std::filesystem::create_directories(base);
    std::string pattern = (base / "torpp-data-XXXXXX").string();
    std::vector<char> writable(pattern.begin(), pattern.end());
    writable.push_back('\0');
    char* created = ::mkdtemp(writable.data());
    if (created == nullptr) {
        throw Error("unable to create temporary data directory");
    }
    return std::filesystem::path(created);
}

std::filesystem::path make_temp_file(const std::filesystem::path& directory, const std::string& prefix) {
    std::filesystem::create_directories(directory);
    std::string pattern = (directory / (prefix + "-XXXXXX")).string();
    std::vector<char> writable(pattern.begin(), pattern.end());
    writable.push_back('\0');
    const int fd = ::mkstemp(writable.data());
    if (fd < 0) {
        throw Error("unable to create temporary file");
    }
    ::close(fd);
    return std::filesystem::path(writable.data());
}

std::vector<char*> build_argv(std::vector<std::string>& args) {
    std::vector<char*> argv;
    argv.reserve(args.size() + 1);
    for (std::string& arg : args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);
    return argv;
}

bool line_mentions_upload_success(const AsyncEvent& event, const std::string& service_id) {
    for (const std::string& line : event.reply.raw_lines) {
        if (line.find(service_id) != std::string::npos && line.find("UPLOADED") != std::string::npos) {
            return true;
        }
    }
    return false;
}

bool line_mentions_upload_failure(const AsyncEvent& event, const std::string& service_id) {
    for (const std::string& line : event.reply.raw_lines) {
        if (line.find(service_id) != std::string::npos && line.find("FAILED") != std::string::npos) {
            return true;
        }
    }
    return false;
}

}  // namespace

HiddenServiceIdentity::HiddenServiceIdentity(std::string serialized_key)
    : serialized_key_(std::move(serialized_key)) {}

const std::string& HiddenServiceIdentity::serialized_key() const noexcept {
    return serialized_key_;
}

bool HiddenServiceIdentity::empty() const noexcept {
    return serialized_key_.empty();
}

void HiddenServiceIdentity::save_to(const std::filesystem::path& path) const {
    if (serialized_key_.empty()) {
        throw Error("cannot save an empty hidden-service identity");
    }
    detail::write_text_file(path, serialized_key_ + "\n");
    std::filesystem::permissions(
        path,
        std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
        std::filesystem::perm_options::replace);
}

HiddenServiceIdentity HiddenServiceIdentity::load_from(const std::filesystem::path& path) {
    return HiddenServiceIdentity(detail::trim(detail::read_text_file(path)));
}

OnionService::OnionService(
    std::shared_ptr<ControlClient> control,
    std::string service_id,
    std::optional<HiddenServiceIdentity> identity,
    std::vector<OnionPortMapping> port_mappings)
    : control_(std::move(control)),
      service_id_(std::move(service_id)),
      identity_(std::move(identity)),
      port_mappings_(std::move(port_mappings)),
      active_(!service_id_.empty()) {}

OnionService::~OnionService() {
    try {
        close();
    } catch (...) {
    }
}

OnionService::OnionService(OnionService&& other) noexcept {
    *this = std::move(other);
}

OnionService& OnionService::operator=(OnionService&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    try {
        close();
    } catch (...) {
    }
    control_ = std::move(other.control_);
    service_id_ = std::move(other.service_id_);
    identity_ = std::move(other.identity_);
    port_mappings_ = std::move(other.port_mappings_);
    active_ = other.active_;
    other.active_ = false;
    other.service_id_.clear();
    return *this;
}

const std::string& OnionService::id() const noexcept {
    return service_id_;
}

const std::optional<HiddenServiceIdentity>& OnionService::identity() const noexcept {
    return identity_;
}

const std::vector<OnionPortMapping>& OnionService::port_mappings() const noexcept {
    return port_mappings_;
}

std::string OnionService::address() const {
    return service_id_.empty() ? std::string() : service_id_ + ".onion";
}

bool OnionService::active() const noexcept {
    return active_;
}

void OnionService::save_identity(const std::filesystem::path& path) const {
    if (!identity_) {
        throw Error("this onion service does not have a private identity to save");
    }
    identity_->save_to(path);
}

void OnionService::close() {
    if (!active_) {
        return;
    }
    if (control_) {
        control_->del_onion(service_id_);
    }
    active_ = false;
    service_id_.clear();
}

Tor::Tor(std::shared_ptr<ControlClient> control) : control_(std::move(control)) {}

Tor::~Tor() {
    close();
}

Tor::Tor(Tor&& other) noexcept {
    *this = std::move(other);
}

Tor& Tor::operator=(Tor&& other) noexcept {
    if (this == &other) {
        return *this;
    }
    close();
    control_ = std::move(other.control_);
    data_directory_ = std::move(other.data_directory_);
    delete_data_directory_on_close_ = other.delete_data_directory_on_close_;
    stop_process_on_close_ = other.stop_process_on_close_;
    process_id_ = other.process_id_;
    control_port_ = other.control_port_;

    other.delete_data_directory_on_close_ = false;
    other.stop_process_on_close_ = false;
    other.process_id_ = -1;
    other.control_port_.reset();
    other.data_directory_.clear();
    return *this;
}

Tor Tor::start(const StartConfig& config) {
    Tor tor;
    std::filesystem::path data_directory = config.data_directory;
    bool delete_data_directory_on_close = false;

    if (data_directory.empty()) {
        const std::filesystem::path temp_base =
            config.temp_data_directory_base.empty() ? std::filesystem::current_path() : config.temp_data_directory_base;
        data_directory = make_temp_directory(std::filesystem::absolute(temp_base));
        delete_data_directory_on_close = !config.retain_temp_data_directory;
    } else {
        data_directory = std::filesystem::absolute(data_directory);
        std::filesystem::create_directories(data_directory);
    }

    std::filesystem::path torrc_file =
        config.torrc_file ? std::filesystem::absolute(*config.torrc_file) : make_temp_file(data_directory, "torrc");
    if (!std::filesystem::exists(torrc_file)) {
        detail::write_text_file(torrc_file, "");
    }

    std::optional<std::filesystem::path> control_port_file;
    if (!config.control_port) {
        control_port_file = make_temp_file(data_directory, "control-port");
    }

    std::vector<std::string> args;
    args.push_back(config.tor_path);
    args.push_back("--DataDirectory");
    args.push_back(data_directory.string());
    if (!config.disable_cookie_auth) {
        args.push_back("--CookieAuthentication");
        args.push_back("1");
    }
    if (!config.enable_network) {
        args.push_back("--DisableNetwork");
        args.push_back("1");
    }
    if (config.hush) {
        args.push_back("--hush");
    }
    if (config.auto_socks_port) {
        args.push_back("--SocksPort");
        args.push_back("auto");
    }
    args.push_back("-f");
    args.push_back(torrc_file.string());
    if (config.control_port) {
        args.push_back("--ControlPort");
        args.push_back(std::to_string(*config.control_port));
    } else {
        args.push_back("--ControlPort");
        args.push_back("auto");
        args.push_back("--ControlPortWriteToFile");
        args.push_back(control_port_file->string());
    }
    args.insert(args.end(), config.extra_args.begin(), config.extra_args.end());

    const pid_t pid = ::fork();
    if (pid < 0) {
        throw Error("failed to fork tor process");
    }
    if (pid == 0) {
        const int null_fd = ::open("/dev/null", O_RDWR);
        if (null_fd >= 0) {
            ::dup2(null_fd, STDOUT_FILENO);
            ::dup2(null_fd, STDERR_FILENO);
            if (null_fd > STDERR_FILENO) {
                ::close(null_fd);
            }
        }
        std::vector<char*> argv = build_argv(args);
        ::execvp(argv.front(), argv.data());
        _exit(127);
    }

    try {
        std::uint16_t control_port = config.control_port.value_or(0);
        if (!config.control_port) {
            const auto deadline = std::chrono::steady_clock::now() + config.startup_timeout;
            while (std::chrono::steady_clock::now() < deadline) {
                if (std::filesystem::exists(*control_port_file) && std::filesystem::file_size(*control_port_file) > 0) {
                    control_port = detail::parse_control_port_file(detail::read_text_file(*control_port_file));
                    break;
                }
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
            if (control_port == 0) {
                throw Error("timed out waiting for Tor to report its control port");
            }
        }

        auto control = std::make_shared<ControlClient>(ControlClient::connect_tcp("127.0.0.1", control_port, config.command_timeout));
        if (!config.disable_eager_auth) {
            control->authenticate(config.control_password);
        }

        tor = Tor(std::move(control));
        tor.data_directory_ = std::move(data_directory);
        tor.delete_data_directory_on_close_ = delete_data_directory_on_close;
        tor.stop_process_on_close_ = true;
        tor.process_id_ = pid;
        tor.control_port_ = control_port;
        return tor;
    } catch (...) {
        ::kill(pid, SIGTERM);
        ::waitpid(pid, nullptr, 0);
        if (delete_data_directory_on_close) {
            std::error_code ignored;
            std::filesystem::remove_all(data_directory, ignored);
        }
        throw;
    }
}

ControlClient& Tor::control() {
    if (!control_) {
        throw Error("Tor control client is not available");
    }
    return *control_;
}

const ControlClient& Tor::control() const {
    if (!control_) {
        throw Error("Tor control client is not available");
    }
    return *control_;
}

const std::filesystem::path& Tor::data_directory() const noexcept {
    return data_directory_;
}

std::optional<std::uint16_t> Tor::control_port() const noexcept {
    return control_port_;
}

int Tor::process_id() const noexcept {
    return process_id_;
}

void Tor::enable_network(bool wait_for_bootstrap, std::chrono::milliseconds timeout) {
    std::vector<KeyValue> disable_network = control().get_conf({"DisableNetwork"});
    if (!disable_network.empty() && disable_network.front().value && *disable_network.front().value == "1") {
        control().set_conf({KeyValue{"DisableNetwork", std::string("0")}});
    }
    if (!wait_for_bootstrap) {
        return;
    }

    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto phase = control().get_info_single("status/bootstrap-phase");
        if (phase) {
            const auto progress = detail::extract_progress(*phase);
            if (progress && *progress >= 100) {
                return;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
    }
    throw Error("timed out waiting for Tor bootstrap");
}

std::optional<std::string> Tor::socks_listener() const {
    const auto listener = const_cast<Tor*>(this)->control().get_info_single("net/listeners/socks");
    if (!listener || listener->empty()) {
        return std::nullopt;
    }
    std::string value = detail::unescape_quoted(*listener);
    const std::size_t space = value.find(' ');
    if (space != std::string::npos) {
        value = value.substr(0, space);
    }
    return value;
}

Dialer Tor::dialer(const DialerConfig& config) const {
    Dialer dialer;
    if (!config.skip_enable_network) {
        const_cast<Tor*>(this)->enable_network(true);
    }

    const std::string proxy_address = config.proxy_address ? *config.proxy_address : socks_listener().value_or("");
    if (proxy_address.empty()) {
        throw Error("Tor does not have a discoverable SOCKS listener");
    }

    dialer = Dialer(proxy_address);
    if (config.username && config.password) {
        dialer.set_basic_auth(*config.username, *config.password);
    }
    return dialer;
}

OnionService Tor::create_onion_service(const OnionServiceConfig& config) {
    if (config.port_mappings.empty()) {
        throw Error("at least one onion port mapping is required");
    }

    AddOnionRequest request;
    request.key_blob = config.identity ? config.identity->serialized_key() : "NEW:ED25519-V3";
    request.max_streams = config.max_streams;
    if (config.discard_key && !config.identity) {
        request.flags.push_back("DiscardPK");
    }
    if (config.detach) {
        request.flags.push_back("Detach");
    }
    if (!config.client_auth_v3.empty()) {
        request.flags.push_back("V3Auth");
    }
    if (config.non_anonymous) {
        request.flags.push_back("NonAnonymous");
    }
    if (config.max_streams_close_circuit) {
        request.flags.push_back("MaxStreamsCloseCircuit");
    }
    request.client_auth_v3 = config.client_auth_v3;
    for (const OnionPortMapping& mapping : config.port_mappings) {
        request.ports.push_back({mapping.virt_port, mapping.target});
    }

    const AddOnionResponse response = control().add_onion(request);
    std::optional<HiddenServiceIdentity> identity;
    if (response.private_key_blob) {
        identity = HiddenServiceIdentity(*response.private_key_blob);
    } else if (config.identity) {
        identity = config.identity;
    }

    OnionService service(control_, response.service_id, identity, config.port_mappings);

    if (!config.wait_for_publication) {
        return service;
    }

    enable_network(true);
    control().set_events({"HS_DESC"});
    try {
        const auto deadline = std::chrono::steady_clock::now() + config.publication_timeout;
        while (std::chrono::steady_clock::now() < deadline) {
            const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
            const auto event = control().poll_event(std::min(remaining, std::chrono::milliseconds(500)));
            if (!event) {
                continue;
            }
            if (line_mentions_upload_success(*event, service.id())) {
                control().set_events({});
                return service;
            }
            if (line_mentions_upload_failure(*event, service.id())) {
                throw Error("Tor reported a hidden-service upload failure");
            }
        }
    } catch (...) {
        try {
            control().set_events({});
        } catch (...) {
        }
        service.close();
        throw;
    }
    control().set_events({});
    service.close();
    throw Error("timed out waiting for onion service publication");
}

void Tor::close() {
    if (control_) {
        try {
            control_->close();
        } catch (...) {
        }
        control_.reset();
    }

    if (stop_process_on_close_ && process_id_ > 0) {
        ::kill(process_id_, SIGTERM);
        for (int attempt = 0; attempt < 20; ++attempt) {
            int status = 0;
            const pid_t result = ::waitpid(process_id_, &status, WNOHANG);
            if (result == process_id_) {
                process_id_ = -1;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        if (process_id_ > 0) {
            ::kill(process_id_, SIGKILL);
            ::waitpid(process_id_, nullptr, 0);
            process_id_ = -1;
        }
    }

    if (delete_data_directory_on_close_ && !data_directory_.empty()) {
        std::error_code ignored;
        std::filesystem::remove_all(data_directory_, ignored);
    }

    delete_data_directory_on_close_ = false;
    stop_process_on_close_ = false;
    control_port_.reset();
    data_directory_.clear();
}

}  // namespace torpp
