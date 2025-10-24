# Network Packet Monitor - Assignment 2

## Description

A network packet capture and analysis system implemented in C++ using custom Stack and Queue data structures.

## Features

- Continuous packet capture using raw sockets

- Custom Stack for protocol layer parsing (Ethernet, IPv4, IPv6, TCP, UDP)

- Custom Queue for packet management

- Packet filtering by source/destination IP

- Packet replay with error handling and retry mechanism

## Requirements

- Linux operating system

- Root privileges (sudo)

- g++ compiler

## Compilation

```bash

g++ -o network_monitor network_monitor.cpp

```

## Usage

```bash

sudo ./network_monitor

```

## Network Interface

The program is configured for interface: **wlp1s0**

If your interface is different, modify line 553 in the code.

## Author

Noor ul Saba (511551) 
