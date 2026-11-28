#pragma once

#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace trustport::identity {

struct Config {
    std::string issuer;
    std::string client_id;
    std::string client_secret;
    std::string redirect_uri;
    std::vector<std::string> scopes = {"openid", "profile", "email"};
};

struct PkcePair {
    std::string code_verifier;
    std::string code_challenge;
    std::string method = "S256";
};

struct HttpResponse {
    int status_code = 0;
    std::string body;
};

using HttpTransport = std::function<HttpResponse(
    const std::string& method,
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    const std::string& body)>;

class OAuthError : public std::runtime_error {
public:
    OAuthError(std::string code, std::string description = "", int status_code = 400);

    const std::string& code() const noexcept { return code_; }
    const std::string& description() const noexcept { return description_; }
    int status_code() const noexcept { return status_code_; }

private:
    std::string code_;
    std::string description_;
    int status_code_;
};

PkcePair generate_pkce();
std::string generate_state();
std::string generate_nonce();

class Client {
public:
    explicit Client(Config config, HttpTransport transport = nullptr);

    const std::string& issuer() const noexcept { return issuer_; }

    std::string build_authorization_url(
        const std::string& state = "",
        const std::string& nonce = "",
        const std::string& code_challenge = "",
        const std::string& override_redirect_uri = "",
        const std::string& prompt = "") const;

    std::string verify_callback(
        const std::map<std::string, std::string>& query_params,
        const std::string& expected_state = "") const;

    std::string exchange_code_json(
        const std::string& code,
        const std::string& code_verifier = "",
        const std::string& override_redirect_uri = "") const;

    std::string get_userinfo_json(const std::string& access_token) const;

    std::string build_logout_url(
        const std::string& post_logout_redirect_uri = "",
        const std::string& state = "") const;

private:
    Config config_;
    std::string issuer_;
    HttpTransport transport_;
};

} // namespace trustport::identity
