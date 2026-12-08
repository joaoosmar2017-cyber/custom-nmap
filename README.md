# Custom Nmap - Port Scanner in Python

A port scanner with a graphical interface, built by me to learn how network scanning, sockets and threads work in Python.

Inspired by Nmap, but written from scratch with Python + Tkinter.

## What it does

- Scans TCP ports on an IP or domain
- Full graphical interface (no terminal needed)
- 4 scan profiles: Common Ports, Quick Scan (1-1024), Custom Range and All Ports (1-65535)
- Multi-threaded - scans up to 500 ports at the same time
- Banner Grabbing - tries to identify the service/version running on the port
- Nmap-style output in console + table of open ports
- Exports the report to .txt
- Stop button to interrupt the scan

## How to use

You need Python installed.

What I learned

building thisHow TCP connection and handshake work
How to use threads to keep the UI responsive
How to do banner grabbingHow to organize a project with GUI + network logic

Built by João Osmar - transitioning from IT Support to Cybersecurity.
