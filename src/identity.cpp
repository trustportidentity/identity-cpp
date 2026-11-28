#include "trustport/identity.hpp"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>

namespace trustport::identity {

namespace {

std::string trim_trailing_slashes(std::string s) {
    while (!s.empty() && s.back() == '/') {
        s.pop_back();
    }
    return s;
}

std::string base64_url_encode(const unsigned char* data, size_t len) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        unsigned int b = static_cast<unsigned int>(data[i]) << 16;
        if (i + 1 < len) b |= static_cast<unsigned int>(data[i + 1]) << 8;
        if (i + 2 < len) b |= static_cast<unsigned int>(data[i + 2]);
        out.push_back(tbl[(b >> 18) & 0x3F]);
        out.push_back(tbl[(b >> 12) & 0x3F]);
        if (i + 1 < len) out.push_back(tbl[(b >> 6) & 0x3F]);
        if (i + 2 < len) out.push_back(tbl[b & 0x3F]);
    }
    return out;
}

std::string base64_encode(const std::string& input) {
    static const char* tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    const auto* data = reinterpret_cast<const unsigned char*>(input.data());
    size_t len = input.size();
    for (size_t i = 0; i < len; i += 3) {
        unsigned int b = static_cast<unsigned int>(data[i]) << 16;
        if (i + 1 < len) b |= static_cast<unsigned int>(data[i + 1]) << 8;
        if (i + 2 < len) b |= static_cast<unsigned int>(data[i + 2]);
        out.push_back(tbl[(b >> 18) & 0x3F]);
        out.push_back(tbl[(b >> 12) & 0x3F]);
        out.push_back(i + 1 < len ? tbl[(b >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < len ? tbl[b & 0x3F] : '=');
    }
    return out;
}

std::string url_encode(const std::string& value) {
    std::ostringstream escaped;
    escaped.fill('0');
    escaped << std::hex;
    for (unsigned char c : value) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            escaped << c;
        } else {
            escaped << std::uppercase << '%' << std::setw(2) << int(c) << std::nouppercase;
        }
    }
    return escaped.str();
}

std::string encode_form(const std::vector<std::pair<std::string, std::string>>& items) {
    std::string out;
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) out.push_back('&');
        out += url_encode(items[i].first) + "=" + url_encode(items[i].second);
    }
    return out;
}

std::string random_token(size_t num_bytes) {
    std::vector<unsigned char> buf(num_bytes);
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
        throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    return base64_url_encode(buf.data(), buf.size());
}

bool constant_time_equals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    }
    return diff == 0;
}

} // namespace

OAuthError::OAuthError(std::string code, std::string description, int status_code)
    : std::runtime_error(description.empty()
          ? "TrustPort OAuth error: " + code
          : "TrustPort OAuth error (" + code + "): " + description),
      code_(std::move(code)),
      description_(std::move(description)),
      status_code_(status_code) {}

PkcePair generate_pkce() {
    std::string verifier = random_token(48);
    unsigned char hash[EVP_MAX_MD_SIZE];
    unsigned int hash_len = 0;
    if (EVP_Digest(verifier.data(), verifier.size(), hash, &hash_len, EVP_sha256(), nullptr) != 1) {
        throw std::runtime_error("OpenSSL SHA-256 failed");
    }
    return PkcePair{verifier, base64_url_encode(hash, hash_len), "S256"};
}

std::string generate_state() { return random_token(32); }
std::string generate_nonce() { return random_token(32); }

Client::Client(Config config, HttpTransport transport)
    : config_(std::move(config)),
      issuer_(trim_trailing_slashes(config_.issuer)),
      transport_(std::move(transport)) {
    if (issuer_.empty()) {
        throw std::invalid_argument("issuer is required");
    }
    if (config_.scopes.empty()) {
        config_.scopes = {"openid", "profile", "email"};
    }
}

std::string Client::build_authorization_url(
    const std::string& state,
    const std::string& nonce,
    const std::string& code_challenge,
    const std::string& override_redirect_uri,
    const std::string& prompt) const {
    if (config_.client_id.empty()) {
        throw std::invalid_argument("client_id is required");
    }
    std::string target_redirect = override_redirect_uri.empty() ? config_.redirect_uri : override_redirect_uri;
    if (target_redirect.empty()) {
        throw std::invalid_argument("redirect_uri is required");
    }

    std::string scope_joined;
    for (size_t i = 0; i < config_.scopes.size(); ++i) {
        if (i > 0) scope_joined.push_back(' ');
        scope_joined += config_.scopes[i];
    }

    std::vector<std::pair<std::string, std::string>> params = {
        {"response_type", "code"},
        {"client_id", config_.client_id},
        {"redirect_uri", target_redirect},
        {"scope", scope_joined},
    };
    if (!state.empty()) params.emplace_back("state", state);
    if (!nonce.empty()) params.emplace_back("nonce", nonce);
    if (!code_challenge.empty()) {
        params.emplace_back("code_challenge", code_challenge);
        params.emplace_back("code_challenge_method", "S256");
    }
    if (!prompt.empty()) params.emplace_back("prompt", prompt);

    return issuer_ + "/oauth/authorize?" + encode_form(params);
}

std::string Client::verify_callback(
    const std::map<std::string, std::string>& query_params,
    const std::string& expected_state) const {
    auto err_it = query_params.find("error");
    if (err_it != query_params.end() && !err_it->second.empty()) {
        auto desc_it = query_params.find("error_description");
        throw OAuthError(err_it->second, desc_it != query_params.end() ? desc_it->second : "");
    }
    if (!expected_state.empty()) {
        auto state_it = query_params.find("state");
        std::string actual = state_it != query_params.end() ? state_it->second : "";
        if (!constant_time_equals(expected_state, actual)) {
            throw std::invalid_argument("OAuth state mismatch");
        }
    }
    auto iss_it = query_params.find("iss");
    if (iss_it != query_params.end() && !iss_it->second.empty() &&
        trim_trailing_slashes(iss_it->second) != issuer_) {
        throw std::invalid_argument("OAuth issuer mismatch");
    }
    auto code_it = query_params.find("code");
    if (code_it == query_params.end() || code_it->second.empty()) {
        throw std::invalid_argument("Missing authorization code in callback");
    }
    return code_it->second;
}

std::string Client::exchange_code_json(
    const std::string& code,
    const std::string& code_verifier,
    const std::string& override_redirect_uri) const {
    if (!transport_) {
        throw std::runtime_error("HttpTransport callback is required for network calls");
    }
    std::vector<std::pair<std::string, std::string>> form = {
        {"grant_type", "authorization_code"},
        {"code", code},
    };
    std::string target_redirect = override_redirect_uri.empty() ? config_.redirect_uri : override_redirect_uri;
    if (!target_redirect.empty()) form.emplace_back("redirect_uri", target_redirect);
    if (!code_verifier.empty()) form.emplace_back("code_verifier", code_verifier);

    std::map<std::string, std::string> headers = {
        {"Content-Type", "application/x-www-form-urlencoded"},
        {"Accept", "application/json"},
    };
    if (!config_.client_id.empty() && !config_.client_secret.empty()) {
        headers["Authorization"] = "Basic " + base64_encode(config_.client_id + ":" + config_.client_secret);
    } else if (!config_.client_id.empty()) {
        form.emplace_back("client_id", config_.client_id);
    }

    auto resp = transport_("POST", issuer_ + "/oauth/token", headers, encode_form(form));
    if (resp.status_code < 200 || resp.status_code >= 300) {
        throw OAuthError("token_exchange_failed", resp.body, resp.status_code);
    }
    return resp.body;
}

std::string Client::get_userinfo_json(const std::string& access_token) const {
    if (!transport_) {
        throw std::runtime_error("HttpTransport callback is required for network calls");
    }
    auto resp = transport_("GET", issuer_ + "/oidc/userinfo",
        {{"Authorization", "Bearer " + access_token}, {"Accept", "application/json"}}, "");
    if (resp.status_code < 200 || resp.status_code >= 300) {
        throw OAuthError("userinfo_failed", resp.body, resp.status_code);
    }
    return resp.body;
}

std::string Client::build_logout_url(
    const std::string& post_logout_redirect_uri,
    const std::string& state) const {
    std::vector<std::pair<std::string, std::string>> params;
    if (!post_logout_redirect_uri.empty()) params.emplace_back("post_logout_redirect_uri", post_logout_redirect_uri);
    if (!state.empty()) params.emplace_back("state", state);
    if (params.empty()) return issuer_ + "/oidc/logout";
    return issuer_ + "/oidc/logout?" + encode_form(params);
}

} // namespace trustport::identity
