#pragma once
#include <cstddef>

// Counters and caches shared by all websocket sessions (event-loop thread only).
struct SharedState {
    std::size_t sessions = 0;
    std::size_t streams = 0;
    std::size_t http_conns = 0;
    std::size_t pending_bytes = 0;   // client->server bytes queued, all sessions
};
