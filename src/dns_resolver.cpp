#include "dns_resolver.hpp"
#include <algorithm>

namespace asio = boost::asio;
using tcp = asio::ip::tcp;

DnsResolver::Ticket DnsResolver::resolve(std::string host, Callback done) {
    boost::system::error_code ec;
    auto address = asio::ip::make_address(host, ec);
    if (!ec) {
        done({address});
        return {};
    }
    for (char& c : host) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    if (auto* cached = cache_.find(host)) {
        done(*cached);
        return {};
    }
    auto it = pending_.find(host);
    if (it == pending_.end() && pending_.size() >= limit_) {
        done({});
        return {};
    }
    bool first = it == pending_.end();
    auto& waiters = first ? pending_[host] : it->second;
    if (waiters.size() >= limit_) {
        waiters.erase(std::remove_if(waiters.begin(), waiters.end(),
                      [](const auto& w) { return w.expired(); }), waiters.end());
    }
    auto ticket = std::make_shared<Callback>(std::move(done));
    waiters.emplace_back(ticket);
    if (first) {
        asio::post(pool_, [this, host = std::move(host)] {
            boost::system::error_code error;
            tcp::resolver resolver(pool_);
            auto results = resolver.resolve(host, "0", tcp::resolver::numeric_service, error);
            Addresses addresses;
            if (!error) {
                for (const auto& r : results) addresses.push_back(r.endpoint().address());
                // Preserve resolver order within each family. Most deployments
                // have a working IPv4 route even when IPv6 is unavailable.
                std::stable_partition(addresses.begin(), addresses.end(),
                                      [](const auto& a) { return a.is_v4(); });
            }
            asio::post(ioc_, [this, host, addresses = std::move(addresses)] {
                auto group = pending_.extract(host);
                cache_.put(host, addresses);
                for (const auto& weak : group.mapped())
                    if (auto cb = weak.lock()) (*cb)(addresses);
            });
        });
    }
    return ticket;
}
