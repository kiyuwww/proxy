#include "config.hpp"

#include <cstdlib>
#include <charconv>
#include <climits>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace {

// Minimal .env loader: KEY=VALUE per line, '#' comments, optional quotes.
void load_dotenv(const char* path) {
    std::ifstream in(path);
    if (!in) return;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string key = line.substr(0, eq);
        std::string val = line.substr(eq + 1);
        while (!key.empty() && (key.back() == ' ' || key.back() == '\r')) key.pop_back();
        while (!val.empty() && (val.back() == '\r' || val.back() == ' ')) val.pop_back();
        if (val.size() >= 2 && (val.front() == '"' || val.front() == '\'') && val.back() == val.front())
            val = val.substr(1, val.size() - 2);
        if (!key.empty() && std::getenv(key.c_str()) == nullptr)
            setenv(key.c_str(), val.c_str(), 0);
    }
}

std::string env_str(const char* name, const std::string& def) {
    const char* v = std::getenv(name);
    return (v && *v) ? std::string(v) : def;
}

bool env_bool(const char* name, bool def) {
    const char* v = std::getenv(name);
    if (!v || !*v) return def;
    std::string s(v);
    if (s == "1" || s == "true" || s == "yes" || s == "on") return true;
    if (s == "0" || s == "false" || s == "no" || s == "off") return false;
    throw std::runtime_error(std::string("invalid boolean for ") + name);
}

int parse_number(const char* name, std::string_view input, int minimum, int maximum) {
    while (!input.empty() && input.front() == ' ') input.remove_prefix(1);
    while (!input.empty() && input.back() == ' ') input.remove_suffix(1);
    int number = 0;
    const auto end = input.data() + input.size();
    const auto r = std::from_chars(input.data(), end, number);
    if (r.ec != std::errc{} || r.ptr != end || number < minimum || number > maximum)
        throw std::runtime_error(std::string("invalid value for ") + name + " (expected " +
                                 std::to_string(minimum) + ".." + std::to_string(maximum) + ")");
    return number;
}

int env_int(const char* name, int def, int minimum = 0, int maximum = INT_MAX) {
    const char* v = std::getenv(name);
    if (!v || !*v) return def;
    return parse_number(name, v, minimum, maximum);
}

}  // namespace

Config load_config() {
    load_dotenv(".env");

    Config c;
    c.host = env_str("HOST", c.host);
    c.port = static_cast<std::uint16_t>(env_int("PORT", c.port, 1, 65535));
    c.public_dir = env_str("PUBLIC_DIR", c.public_dir);
    c.static_dir = env_str("STATIC_DIR", c.static_dir);
    c.database_url = env_str("DATABASE_URL", "");
    c.cookie_secure = env_bool("COOKIE_SECURE", true);
    c.session_days = env_int("SESSION_DAYS", c.session_days, 1, INT_MAX / 86400);
    c.allow_private_ips = env_bool("ALLOW_PRIVATE_IPS", false);
    c.allow_loopback_ips = env_bool("ALLOW_LOOPBACK_IPS", false);
    c.max_streams_per_session = env_int("MAX_STREAMS", c.max_streams_per_session);
    c.max_total_streams = env_int("MAX_TOTAL_STREAMS", c.max_total_streams);
    c.max_sessions = env_int("MAX_SESSIONS", c.max_sessions);
    c.max_http_connections = env_int("MAX_HTTP_CONNECTIONS", c.max_http_connections, 1);
    c.dns_ttl_sec = env_int("DNS_TTL_SEC", c.dns_ttl_sec);
    c.connect_timeout_sec = env_int("CONNECT_TIMEOUT_SEC", c.connect_timeout_sec, 1);
    c.stream_idle_timeout_sec = env_int("STREAM_IDLE_TIMEOUT_SEC", c.stream_idle_timeout_sec, 1);
    c.trust_proxy = env_bool("TRUST_PROXY", c.trust_proxy);
    c.max_users = env_int("MAX_USERS", c.max_users);
    c.register_per_ip_per_hour = env_int("REGISTER_PER_IP_PER_HOUR", c.register_per_ip_per_hour);

    std::string bp = env_str("BLOCKED_PORTS", "");
    if (!bp.empty()) {
        c.blocked_ports.clear();
        if (bp != "none") {
            std::stringstream ss(bp);
            std::string item;
            while (std::getline(ss, item, ',')) {
                c.blocked_ports.push_back(parse_number("BLOCKED_PORTS", item, 1, 65535));
            }
        }
    }

    std::string bl = env_str("HOSTNAME_BLACKLIST", "");
    if (!bl.empty()) {
        c.hostname_blacklist_regex.clear();
        std::stringstream ss(bl);
        std::string item;
        while (std::getline(ss, item, ',')) if (!item.empty()) c.hostname_blacklist_regex.push_back(item);
    }

    if (c.database_url.empty())
        throw std::runtime_error("DATABASE_URL is not set");
    return c;
}
