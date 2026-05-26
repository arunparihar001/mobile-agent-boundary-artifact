import sqlite3

conn = sqlite3.connect("usage.db")
conn.execute("UPDATE api_keys SET scan_count = ? WHERE key = ?", (1, "BoundaryTrace_live_test123"))
conn.commit()
conn.close()

print("scan_count reset to 1")


