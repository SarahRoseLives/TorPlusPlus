#include <torpp/tor.hpp>

#include <cassert>
#include <filesystem>
#include <iostream>

int main() {
    torpp::Tor tor = torpp::Tor::start({});

    const auto version = tor.control().protocol_info().tor_version;
    assert(version.has_value());

    torpp::OnionServiceConfig config;
    config.port_mappings.push_back({80, "127.0.0.1:8080"});
    config.wait_for_publication = false;

    torpp::OnionService first = tor.create_onion_service(config);
    assert(!first.id().empty());
    assert(first.identity().has_value());

    const std::filesystem::path identity_path =
        std::filesystem::temp_directory_path() / "torpp-smoke-identity.key";
    first.save_identity(identity_path);

    const std::string first_id = first.id();
    first.close();

    torpp::OnionServiceConfig second_config;
    second_config.port_mappings.push_back({80, "127.0.0.1:8080"});
    second_config.identity = torpp::HiddenServiceIdentity::load_from(identity_path);
    second_config.wait_for_publication = false;

    torpp::OnionService second = tor.create_onion_service(second_config);
    assert(second.id() == first_id);

    std::error_code ignored;
    std::filesystem::remove(identity_path, ignored);

    tor.enable_network(false);
    const auto socks_listener = tor.socks_listener();
    assert(socks_listener.has_value());

    std::cout << "Tor++ smoke test passed with Tor " << *version << '\n';
    return 0;
}
