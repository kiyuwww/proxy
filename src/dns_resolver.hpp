#pragma once
#include "dns_cache.hpp"
#include <boost/asio.hpp>
#include <functional>
#include <memory>

// Only blocking lookups run on the pool. The event loop owns the cache and
// coalesces requests by name across tabs, users and destination ports.
class DnsResolver {
public:
    using Addresses = std::vector<boost::asio::ip::address>;
    using Callback = std::function<void(const Addresses&)>;
    using Ticket = std::shared_ptr<Callback>;

    DnsResolver(boost::asio::io_context& ioc, int ttl, std::size_t limit)
        : ioc_(ioc), cache_(ttl, 1024), limit_(limit) {}
    ~DnsResolver() {
        pool_.stop();
        pool_.join();
    }

    // Cache hits finish inline. For a miss the caller owns the subscription:
    // dropping the ticket detaches just that stream from the shared lookup.
    Ticket resolve(std::string host, Callback done);

private:
    boost::asio::io_context& ioc_;
    DnsCache cache_;
    std::size_t limit_;
    std::unordered_map<std::string, std::vector<std::weak_ptr<Callback>>> pending_;
    boost::asio::thread_pool pool_{4};
};
