#pragma once
#include <boost/asio/ip/address.hpp>

#include <chrono>
#include <list>
#include <string>
#include <unordered_map>
#include <vector>

// Small TTL cache for DNS answers (event-loop thread only, no locking).
// A page load opens dozens of connections to the same few hosts; without the cache
// each one costs a getaddrinfo round trip on a slow, shared CPU.
class DnsCache {
public:
    DnsCache(int ttl_sec, std::size_t max_entries) : ttl_(ttl_sec), max_(max_entries) {}
    DnsCache(const DnsCache&) = delete;
    DnsCache& operator=(const DnsCache&) = delete;

    const std::vector<boost::asio::ip::address>* find(const std::string& host) {
        auto it = map_.find(host);
        if (it == map_.end()) return nullptr;
        if (std::chrono::steady_clock::now() >= it->second.expires) {
            recent_.erase(it->second.position);
            map_.erase(it);
            return nullptr;
        }
        recent_.splice(recent_.begin(), recent_, it->second.position);
        return &it->second.addrs;
    }
    void put(const std::string& host, std::vector<boost::asio::ip::address> addrs) {
        if (!max_ || ttl_ <= 0 || addrs.empty()) return;
        const auto expires = std::chrono::steady_clock::now() + std::chrono::seconds(ttl_);
        auto it = map_.find(host);
        if (it != map_.end()) {
            recent_.splice(recent_.begin(), recent_, it->second.position);
            it->second.addrs = std::move(addrs);
            it->second.expires = expires;
            return;
        }
        if (map_.size() >= max_) {
            map_.erase(recent_.back());
            recent_.pop_back();
        }
        recent_.push_front(host);
        map_.emplace(host, Entry{std::move(addrs), expires, recent_.begin()});
    }

private:
    struct Entry {
        std::vector<boost::asio::ip::address> addrs;
        std::chrono::steady_clock::time_point expires;
        std::list<std::string>::iterator position;
    };
    int ttl_;
    std::size_t max_;
    std::list<std::string> recent_;
    std::unordered_map<std::string, Entry> map_;
};
