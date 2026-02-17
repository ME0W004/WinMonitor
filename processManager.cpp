#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include "ProcessManager.h"
#include <iostream>
#include <windows.h>
#include <iomanip>
#include <vector>
#include <tlhelp32.h>
#include <psapi.h>
#include <iphlpapi.h>
#include <ws2tcpip.h>



#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

using namespace std;

// ---------------------------------------------------------
// List process(snapshot method)
// ---------------------------------------------------------
void ListProcesses() {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap == INVALID_HANDLE_VALUE) {
        cerr << "Error: Could not take system snapshot." << endl;
        return;
    }

    PROCESSENTRY32 pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32);

    if (Process32First(hSnap, &pe32)) {
        cout << left << setw(10) << "PID" 
             << setw(10) << "Threads" 
             << "Process Name" << endl;
        cout << "----------------------------------------------------" << endl;
        do {
            wcout << left << setw(10) << pe32.th32ProcessID 
                  << setw(10) << pe32.cntThreads 
                  << pe32.szExeFile << endl;
        } while (Process32Next(hSnap, &pe32));
    }
    CloseHandle(hSnap);
}

// ---------------------------------------------------------
// Memory Analysis
// ---------------------------------------------------------
void GetProcessMemoryDetails(DWORD processID) {
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processID);
    if (hProcess == NULL) {
        cerr << "Error: Access Denied to PID " << processID << endl;
        return;
    }

    PROCESS_MEMORY_COUNTERS pmc;
    if (GetProcessMemoryInfo(hProcess, &pmc, sizeof(pmc))) {
        cout << "\n--- [MEMORY ANALYSIS] PID: " << processID << " ---" << endl;
        cout << "Page Faults:       " << pmc.PageFaultCount << endl;
        cout << "Working Set (RAM): " << pmc.WorkingSetSize / 1024 << " KB" << endl;
        cout << "Pagefile Usage:    " << pmc.PagefileUsage / 1024 << " KB" << endl;
    }
    CloseHandle(hProcess);
}

// ---------------------------------------------------------
// Disk I/O
// ---------------------------------------------------------
void GetProcessIOCounters(DWORD processID) {
    HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, processID);
    if (hProcess == NULL) return;

    IO_COUNTERS ioCounters;
    if (GetProcessIoCounters(hProcess, &ioCounters)) {
        cout << "\n--- [DISK I/O STATS] PID: " << processID << " ---" << endl;
        cout << "Read Operations:  " << ioCounters.ReadOperationCount << endl;
        cout << "Write Operations: " << ioCounters.WriteOperationCount << endl;
        cout << "Bytes Read:       " << ioCounters.ReadTransferCount / 1024 << " KB" << endl;
        cout << "Bytes Written:    " << ioCounters.WriteTransferCount / 1024 << " KB" << endl;
    }
    CloseHandle(hProcess);
}

// ---------------------------------------------------------
// Thread Scanner
// ---------------------------------------------------------
void ListProcessThreads(DWORD ownerPID) {
    HANDLE hThreadSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (hThreadSnap == INVALID_HANDLE_VALUE) return;

    THREADENTRY32 te32;
    te32.dwSize = sizeof(THREADENTRY32);

    cout << "\n--- [THREADS] Owner PID: " << ownerPID << " ---" << endl;
    cout << "Thread ID\tPriority" << endl;

    if (Thread32First(hThreadSnap, &te32)) {
        do {
            if (te32.th32OwnerProcessID == ownerPID) {
                cout << te32.th32ThreadID << "\t\t" << te32.tpBasePri << endl;
            }
        } while (Thread32Next(hThreadSnap, &te32));
    }
    CloseHandle(hThreadSnap);
}

// ---------------------------------------------------------
// Priority Changer
// ---------------------------------------------------------
bool ChangeProcessPriority(DWORD pid, DWORD priorityClass) {
    HANDLE hProcess = OpenProcess(PROCESS_SET_INFORMATION, FALSE, pid);
    if (hProcess == NULL) {
        cerr << "Error: Could not open process (Run as Admin?)" << endl;
        return false;
    }

    if (SetPriorityClass(hProcess, priorityClass)) {
        cout << "Success: Priority Changed!" << endl;
        CloseHandle(hProcess);
        return true;
    } else {
        cerr << "Failed. Error Code: " << GetLastError() << endl;
        CloseHandle(hProcess);
        return false;
    }
}


// ---------------------------------------------------------
// Kill Switch
// ---------------------------------------------------------
bool KillProcess(DWORD pid) {

    HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (hProcess == NULL) {
        cerr << "Error: Could not open process to kill. (Access Denied?)" << endl;
        return false;
    }


    if (TerminateProcess(hProcess, 1)) {
        cout << "Success: Process " << pid << " terminated." << endl;
        CloseHandle(hProcess);
        return true;
    } else {
        cerr << "Failed to terminate. Error: " << GetLastError() << endl;
        CloseHandle(hProcess);
        return false;
    }
}

// ---------------------------------------------------------
// DDL
// ---------------------------------------------------------
void ListProcessModules(DWORD pid) {
    HANDLE hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (hSnap == INVALID_HANDLE_VALUE) {
        return;
    }

    MODULEENTRY32 me32;
    me32.dwSize = sizeof(MODULEENTRY32);

    cout << "\n--- [LOADED DLLs] PID: " << pid << " ---" << endl;
    if (Module32First(hSnap, &me32)) {
        do {
            wcout << " - " << me32.szModule << " (Size: " << me32.modBaseSize / 1024 << " KB)" << endl;
        } while (Module32Next(hSnap, &me32));
    }
    CloseHandle(hSnap);
}

// ---------------------------------------------------------
// Network Scanner
// ---------------------------------------------------------

string GetTcpStateName(DWORD state) {
    switch (state) {
        case MIB_TCP_STATE_CLOSED:     return "CLOSED";
        case MIB_TCP_STATE_LISTEN:     return "LISTENING";
        case MIB_TCP_STATE_SYN_SENT:   return "SYN_SENT";
        case MIB_TCP_STATE_SYN_RCVD:   return "SYN_RCVD";
        case MIB_TCP_STATE_ESTAB:      return "ESTABLISHED";
        case MIB_TCP_STATE_FIN_WAIT1:  return "FIN_WAIT1";
        case MIB_TCP_STATE_FIN_WAIT2:  return "FIN_WAIT2";
        case MIB_TCP_STATE_CLOSE_WAIT: return "CLOSE_WAIT";
        case MIB_TCP_STATE_CLOSING:    return "CLOSING";
        case MIB_TCP_STATE_LAST_ACK:   return "LAST_ACK";
        case MIB_TCP_STATE_TIME_WAIT:  return "TIME_WAIT";
        case MIB_TCP_STATE_DELETE_TCB: return "DELETE_TCB";
        default: return "UNKNOWN";
    }
}

void ListProcessNetworkConnections(DWORD pid) {

    PMIB_TCPTABLE_OWNER_PID pTcpTable;
    DWORD dwSize = 0;
    

    GetExtendedTcpTable(NULL, &dwSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);


    pTcpTable = (PMIB_TCPTABLE_OWNER_PID)malloc(dwSize);
    if (pTcpTable == NULL) {
        cerr << "Error: Allocating memory for TCP table failed." << endl;
        return;
    }


    if (GetExtendedTcpTable(pTcpTable, &dwSize, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) == NO_ERROR) {
        cout << "\n--- [NETWORK CONNECTIONS (TCP)] PID: " << pid << " ---" << endl;
        cout << left << setw(20) << "Local IP" 
             << setw(10) << "Port" 
             << setw(20) << "Remote IP" 
             << setw(10) << "Port" 
             << "State" << endl;
        cout << "------------------------------------------------------------------------" << endl;

        bool found = false;
        for (DWORD i = 0; i < pTcpTable->dwNumEntries; i++) {

            if (pTcpTable->table[i].dwOwningPid == pid) {
                found = true;
                

                struct in_addr ipLocal;
                ipLocal.S_un.S_addr = (u_long)pTcpTable->table[i].dwLocalAddr;
                char localIpStr[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &ipLocal, localIpStr, INET_ADDRSTRLEN);


                struct in_addr ipRemote;
                ipRemote.S_un.S_addr = (u_long)pTcpTable->table[i].dwRemoteAddr;
                char remoteIpStr[INET_ADDRSTRLEN];
                inet_ntop(AF_INET, &ipRemote, remoteIpStr, INET_ADDRSTRLEN);


                unsigned short localPort = ntohs((unsigned short)pTcpTable->table[i].dwLocalPort);
                unsigned short remotePort = ntohs((unsigned short)pTcpTable->table[i].dwRemotePort);

                cout << left << setw(20) << localIpStr 
                     << setw(10) << localPort 
                     << setw(20) << remoteIpStr

                     << setw(10) << remotePort 
                     << GetTcpStateName(pTcpTable->table[i].dwState) << endl;
            }
        }
        if (!found) {
            cout << "No active TCP connections found for this process." << endl;
        }
    } else {
        cerr << "Error: Could not retrieve TCP table." << endl;
    }

    free(pTcpTable);
}


