# TrustPort Identity C++ SDK

Official C++17 SDK for integrating **TrustPort Identity** into native C++ services, desktop apps, and embedded gateways using OAuth 2.0, OpenID Connect (OIDC), and PKCE.

## Requirements

- C++17 compiler (`clang++`, `g++`, or MSVC)
- `OpenSSL` (`libcrypto`)
- CMake `3.16+` (or direct compilation)
- A pluggable `HttpTransport` callback (e.g., `libcurl`, `cpp-httplib`, or `Boost.Beast`) for token exchange and UserInfo calls

## Quick Start

```cpp
#include "trustport/identity.hpp"

using namespace trustport::identity;

auto pkce = generate_pkce();
auto state = generate_state();
auto nonce = generate_nonce();

Client client(Config{
    "https://id.trustportidentity.com",
    "YOUR_CLIENT_ID",
    "YOUR_CLIENT_SECRET", // Omit for public PKCE clients
    "https://app.example.com/auth/callback",
}, myHttpTransport);

std::string auth_url = client.build_authorization_url(state, nonce, pkce.code_challenge);
```

### Verify Callback & Exchange Code

```cpp
std::string code = client.verify_callback(query_params, expected_state);
std::string token_json = client.exchange_code_json(code, pkce.code_verifier);
std::string userinfo_json = client.get_userinfo_json(access_token);
```

## Security Best Practices

- Keep `client_secret` in environment variables or a secure secret store — never embed it in client-side/desktop binaries (use PKCE public clients instead).
- Always validate `state` and `iss` via `verify_callback()` before exchanging an authorization code.
