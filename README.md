# WinMonitor - Low-Level System Monitor & Analyzer

WinMonitor is a native, lightweight system utility designed to interact directly with the Windows NT Kernel. It provides deep insights into process management, memory allocation, disk I/O, and network activity using the raw Win32 API.

> Academic Project: This software was developed as a semester project for the Operating Systems course.

---

## 🚀 Overview

Unlike standard task managers that rely on high-level abstractions, WinMonitor utilizes low-level system calls to retrieve real-time data from the OS kernel. It demonstrates core operating system concepts such as:
* Process Control Block (PCB) Inspection
* Virtual vs. Physical Memory Management
* Thread Scheduling & Priorities
* I/O Subsystem Monitoring
* Network Socket Management

## 🛠 Features

### 1. Process Management
* Enumeration: Lists all active processes using system snapshotting (CreateToolhelp32Snapshot).
* Module Analysis: Displays loaded DLLs for any specific process.
* Termination: Allows forcing a process to exit (Kill Switch).

### 2. Resource Analysis
* Memory Forensics: Distinguishes between Working Set (Physical RAM) and Page File (Virtual Memory) usage. Tracks Page Faults to identify memory thrashing.
* Disk I/O: Monitors real-time Read/Write operations and transfer bytes (IO_COUNTERS).

### 3. Scheduling & Threads
* Thread Scanner: Lists all active threads within a process along with their dynamic priorities.
* Priority Control: Allows changing the Priority Class of a running process (Idle, Normal, High, Realtime) to influence the Windows Scheduler.

### 4. Network Monitoring
* TCP Connections: Maps active TCP connections to specific processes using the IP Helper API.
* Socket Details: Displays Local/Remote IPs and Ports with their current state (e.g., ESTABLISHED, LISTENING).

---

## 💻 Tech Stack

* Language: C++ (Standard 17)
* Platform: Windows (x64/x86)
* Core APIs:
    * Win32 API (Kernel32, User32)
    * PSAPI (Process Status API)
    * IPHLPAPI (IP Helper API)
    * Winsock2 (Windows Sockets)

---


## 🧠 Technical Highlights 

* Snapshot Mechanism: Uses CreateToolhelp32Snapshot to iterate through the kernel's double-linked lists of processes and threads.
* Access Rights: Manages security tokens using OpenProcess with specific flags (e.g., PROCESS_VM_READ, PROCESS_TERMINATE).
* Network Byte Order: Manages Endianness conversion (Big-Endian to Little-Endian) for network ports using ntohs and IP conversion using inet_ntop.

---
