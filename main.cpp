#include <iostream>
#include "ProcessManager.h" 

using namespace std;

int main() {
    int choice;
    while (true) {
        cout << "\n========================================\n";
        cout << "       SYSTEM MONITOR (C++)       \n";
        cout << "========================================\n";
        cout << "1. List All Processes\n";
        cout << "2. Analyze Process (Memory, I/O, Threads)\n";
        cout << "3. Change Process Priority\n";
        cout << "4. Kill Process (Terminate)\n";
        cout << "5. Show Loaded DLLs\n";
        cout << "6. Exit\n";
        cout << "Select Option: ";
        cin >> choice;

        if (choice == 1) {
            ListProcesses();
        } 
        else if (choice == 2) {
            DWORD pid;
            cout << "Enter Process ID (PID): ";
            cin >> pid;
            
            GetProcessMemoryDetails(pid);
            GetProcessIOCounters(pid);
            ListProcessThreads(pid);
        } 
        else if (choice == 3) {
            DWORD pid;
            int level;
            cout << "Enter Process ID (PID): ";
            cin >> pid;
            cout << "Select Priority:\n";
            cout << "1. Idle (Low)\n2. Normal\n3. High\n4. Realtime (Dangerous)\nChoice: ";
            cin >> level;

            DWORD pClass = NORMAL_PRIORITY_CLASS;
            if (level == 1) pClass = IDLE_PRIORITY_CLASS;
            else if (level == 2) pClass = NORMAL_PRIORITY_CLASS;
            else if (level == 3) pClass = HIGH_PRIORITY_CLASS;
            else if (level == 4) pClass = REALTIME_PRIORITY_CLASS;

            ChangeProcessPriority(pid, pClass);
        } 
        else if (choice == 4) {
         DWORD pid;
        cout << "Enter PID to KILL: ";
        cin >> pid;
        cout << "Are you sure? (1: Yes / 0: No): ";
        int confirm;
        cin >> confirm;
        if (confirm == 1) KillProcess(pid);
        }
        else if (choice == 5) {
        DWORD pid;
        cout << "Enter PID: ";
        cin >> pid;
    ListProcessModules(pid);
}

        else {
            cout << "Exiting..." << endl;
            break;
        }
    }
    return 0;
}