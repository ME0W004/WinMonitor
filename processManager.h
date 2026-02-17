#ifndef PROCESS_MANAGER_H
#define PROCESS_MANAGER_H

#include <windows.h>
#include <string>

void ListProcesses();

void GetProcessMemoryDetails(DWORD processID);

void GetProcessIOCounters(DWORD processID);

void ListProcessThreads(DWORD ownerPID);

bool ChangeProcessPriority(DWORD pid, DWORD priorityClass);

bool KillProcess(DWORD pid);

void ListProcessModules(DWORD pid);

void ListProcessNetworkConnections(DWORD pid);

#endif