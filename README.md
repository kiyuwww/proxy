# 🚀 High-Performance C++ Proxy Server

A robust, high-performance proxy server built in modern C++, featuring WISP protocol support, built-in DNS caching, network policy controls, and an integrated web dashboard.

[![C++](https://img.shields.io/badge/C++-17%2F20-blue.svg)](https://isocpp.org/)
[![Docker](https://img.shields.io/badge/Docker-Ready-2496ED.svg)](https://www.docker.com/)
[![License](https://img.shields.io/badge/License-Check_Repo-green.svg)](LICENSE)

---

## ✨ Key Features

* **High-Performance C++ Core**: Powered by a custom multi-threaded HTTP server architecture designed for speed and low latency.
* **WISP Protocol Support**: Implements advanced WISP session management for efficient web proxy tunneling.
* **Smart Routing & Caching**: Includes built-in DNS caching and flexible network policy enforcement.
* **Authentication & Storage**: Secure user management modules integrated with a reliable database layer.
* **Modern Web Frontend**: Shipped with a clean static web interface, service worker support (`sw.js`), and built-in search capabilities.
* **Cloud & Container Ready**: Easily deployable via Docker and Render configuration (`render.yaml`).
* **Comprehensive Test Suite**: Includes automated Node.js test scripts for throughput benchmarking, robustness, and smoke testing.

---

## 📁 Project Structure

```text
proxy-main/
├── CMakeLists.txt        # C++ build configuration
├── Dockerfile            # Container image definition
├── render.yaml           # Render cloud deployment config
├── src/                  # Core C++ backend source code
│   ├── main.cpp          # Application entry point
│   ├── http_server.*     # HTTP server implementation
│   ├── wisp_session.*    # WISP protocol handler
│   ├── db.*              # Database layer operations
│   ├── auth.*            # Authentication module
│   ├── net_policy.*      # Network rules and policies
│   └── dns_cache.hpp     # Fast DNS caching mechanism
├── public/               # Web frontend assets (HTML, CSS, JS)
├── tests/                # Node.js testing suites (throughput, robustness)
└── scripts/              # Helper shell scripts (e.g., asset fetching)
```

---

## 🛠️ Tech Stack

* **Backend**: C++ (CMake, Custom HTTP Server, WISP Protocol)
* **Frontend**: HTML5, CSS3, Modern JavaScript (Service Workers)
* **Testing**: Node.js (`.mjs` asynchronous test scripts)
* **DevOps**: Docker, Render

---

## 🚀 Getting Started

### Prerequisites
* CMake (version 3.10 or higher)
* A modern C++ compiler supporting C++17/20
* Node.js (optional, required only for running performance/robustness tests)

### Building from Source

```bash
# Clone the repository
git clone https://github.com/your-username/proxy-main.git
cd proxy-main

# Create build directory and compile
mkdir build && cd build
cmake ..
make

# Run the server
./proxy_server
```

### Running Tests

```bash
cd tests
node wisp_smoke.mjs
node throughput.mjs
```

---

## 🐳 Docker Deployment

You can build and run the proxy container locally using Docker:

```bash
# Build the Docker image
docker build -t proxy-server .

# Run the container
docker run -p 8080:8080 proxy-server
```

---

## 📜 License

This project is licensed under the terms found in the [LICENSE](LICENSE) file.
