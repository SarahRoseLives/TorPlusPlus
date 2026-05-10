#include <torpp/tor.hpp>

#include <iostream>

int main() {
    torpp::Tor tor = torpp::Tor::start({});

    torpp::OnionServiceConfig config;
    config.port_mappings.push_back({80, "127.0.0.1:8080"});
    config.wait_for_publication = false;

    torpp::OnionService onion = tor.create_onion_service(config);
    onion.save_identity("onion-identity.key");

    std::cout << "Onion address: " << onion.address() << '\n';
    std::cout << "Identity saved to onion-identity.key" << '\n';
    return 0;
}
