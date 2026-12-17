# -*- coding: utf-8 -*-
import re, sys
p = sys.argv[1]
s = open(p, encoding="utf-8", errors="replace").read()
for m in re.finditer(r'name:"([A-Za-z0-9_\-]{3,40})"', s):
    name = m.group(1)
    if name in ("SystemSetting", "OrderManagement", "CardKeyManage", "CustomAntiRed", "SystemMonitor", "HomePage", "AnnouncementManage", "ChatPage", "AdminLogin", "AgentChat", "CustomerChat", "MeetingRoom", "DataTable", "AgentWorkbench"):
        print(m.start(), name)
print("--- components whose name contains keywords ---")
for m in re.finditer(r'name:"([A-Za-z0-9_\-]{3,50})"', s):
    n = m.group(1)
    if any(k in n.lower() for k in ("chat", "admin", "announce", "user", "order", "monitor", "setting", "agent", "collect", "caiji", "link", "backup")):
        print(m.start(), n)
