// Scramjet server (C++): web UI, username/password accounts, and the Wisp
// websocket endpoint (/wisp/) that the browser uses to reach the internet.
//
// One network thread serves files and relays TCP. DNS and account work have
// separate workers, so slow lookups do not stall active downloads or logins.
#include <sys/resource.h>

#include <csignal>
#include <iostream>

#include <boost/asio.hpp>

#include "auth.hpp"
#include "config.hpp"
#include "db.hpp"
#include "http_server.hpp"
#include "net_policy.hpp"
#include "shared_state.hpp"
#include "static_files.hpp"
#include "worker.hpp"

namespace {
void raise_fd_limit() {
    rlimit rl{};
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
}
}  // namespace

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    raise_fd_limit();

    Config cfg;
    try {
        cfg = load_config();
    } catch (const std::exception& e) {
        std::cerr << "config error: " << e.what() << "\n";
        return 1;
    }

    // Static files first: they are what a visitor needs while a sleeping free instance wakes up.
    StaticFiles files;
    files.mount(cfg.public_dir, "/");
    files.mount(cfg.static_dir + "/scram", "/scram/");
    files.mount(cfg.static_dir + "/libcurl", "/libcurl/");
    files.mount(cfg.static_dir + "/baremux", "/baremux/");

    HostnamePolicy policy({});
    try {
        policy = HostnamePolicy(cfg.hostname_blacklist_regex);
    } catch (const std::regex_error& e) {
        std::cerr << "invalid HOSTNAME_BLACKLIST: " << e.what() << "\n";
        return 1;
    }

    // One network thread on purpose: no locks, predictable CPU use on small hosts.
    // Queued HTTP and websocket handlers can release their last references
    // during io_context destruction, so the counters must outlive the context.
    SharedState shared;
    boost::asio::io_context ioc{1};
    DnsResolver dns(ioc, cfg.dns_ttl_sec, cfg.max_total_streams);
    Db db(cfg.database_url);
    Worker worker(ioc, cfg.worker_queue_limit);
    Auth auth(db, cfg, worker);

    // Warm up the database connection (and create tables) in the background: the port
    // is already open, a slow or sleeping database no longer delays startup.
    worker.submit_void([&db]() {
        try { db.connect_and_migrate(); std::cout << "database ready" << std::endl; }
        catch (const std::exception& e) { std::cerr << e.what() << " (will retry on first request)\n"; }
    });
    auth.cleanup_expired();

    AppContext ctx{cfg, files, policy, auth, shared, dns};
    auto server = std::make_shared<HttpServer>(ioc, ctx);
    if (!server->listen()) return 1;

    bool stopping = false;
    boost::asio::signal_set signals(ioc, SIGINT, SIGTERM);
    signals.async_wait([&](boost::system::error_code, int) {
        std::cout << "shutting down" << std::endl;
        stopping = true;
        server->stop();
        ioc.stop();
    });

    // Hourly housekeeping: expired sessions out of the (1 GB) database.
    boost::asio::steady_timer housekeeping(ioc);
    std::function<void()> tick = [&]() {
        housekeeping.expires_after(std::chrono::hours(1));
        housekeeping.async_wait([&](boost::system::error_code ec) {
            if (ec) return;
            auth.cleanup_expired();
            tick();
        });
    };
    tick();

    std::cout << "Scramjet server listening on " << cfg.host << ":" << cfg.port
              << " (" << files.count() << " static files in memory)" << std::endl;

    // A handler exception must not take the whole proxy down for every user.
    while (!stopping) {
        try {
            ioc.run();
            break;
        } catch (const std::exception& e) {
            std::cerr << "unhandled error in event loop: " << e.what() << "\n";
        } catch (...) {
            std::cerr << "unhandled unknown error in event loop\n";
        }
    }
    return 0;
}
