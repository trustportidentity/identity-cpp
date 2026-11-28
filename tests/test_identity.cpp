#include "trustport/identity.hpp"

#include <cassert>
#include <iostream>

int main() {
    using namespace trustport::identity;

    auto pkce = generate_pkce();
    assert(pkce.code_verifier.size() >= 43);
    assert(pkce.code_challenge.size() >= 43);
    assert(pkce.method == "S256");

    auto state = generate_state();
    auto nonce = generate_nonce();
    assert(!state.empty() && !nonce.empty());

    Client client(Config{
        "https://id.trustportidentity.com/",
        "client_123",
        "",
        "https://app.example.com/callback",
    });

    auto auth_url = client.build_authorization_url(state, nonce, pkce.code_challenge);
    assert(auth_url.rfind("https://id.trustportidentity.com/oauth/authorize?", 0) == 0);
    assert(auth_url.find("code_challenge_method=S256") != std::string::npos);

    auto code = client.verify_callback(
        {{"code", "auth_code_1"}, {"state", state}, {"iss", "https://id.trustportidentity.com"}},
        state);
    assert(code == "auth_code_1");

    bool rejected = false;
    try {
        client.verify_callback({{"code", "x"}, {"state", "wrong"}}, state);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    assert(rejected);

    std::cout << "identity-cpp tests: ALL PASSED\n";
    return 0;
}
