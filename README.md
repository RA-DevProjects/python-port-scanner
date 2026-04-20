# Python Port Scanner

A simple asynchronous port scanner written in Python. This project was built for fun and learning with it demonstrating basic networking concepts such as port scanning, concurrency, and host discovery.

---

## Features

-Scan common ports (aka fast mode)
-Scan custom port ranges
-Asynchronous scanning using `asyncio`
-Basic service detection (e.g. HTTP, SSH etc)
-Local network device discovery (/24 subnet)

---

## How It Works

The scanner attempts to establish TCP connections to target ports.
- If a connection succeeds -> the port is considered **open**
- If it fails or times out -> the port is considered **closed or filtered**

The program uses asynchronous tasks to scan many ports at the same time, making it much faster than a simple loop.

---

## Authors Notes

Educational Purposes: Displays proper understanding of python through the use of a working port scanner developed in python.

Author: Created by RA-DevProjects

GitHub profile: https://github.com/RA-DevProjects

Contributions: Pull requests and issue reports are welcomed. I don't further plan to expand on this project in the future.

Originality: Since we live in 2026, I should note that this project was not made with any kind of AI involvement.
