def parse_log(path):
    entries = []
    with open(path) as f:
        for line in f:
            parts = line.split()
            entries.append({"date": parts[0], "time": parts[1], "ip": parts[2], "user": parts[3], "status": parts[4]})
    return entries

def count_fails(entries):
    counts = {}
    for e in entries:
        if e["status"] == "FAIL":
            ip = e["ip"]
            counts[ip] = counts.get(ip, 0) + 1
    return counts

def flag_brute_force(counts, threshold=3):
    flagged = []
    for ip, count in counts.items():
        if count >= threshold:
            flagged.append(ip)
    return flagged

def success_after_fails(entries, threshold=3):
    counts = count_fails(entries)
    flagged = []
    for e in entries:
        ip = e["ip"]
        if e["status"] == "SUCCESS" and counts.get(ip, 0) >= threshold and ip not in flagged:
            flagged.append(ip)
    return flagged

if __name__ == "__main__":
    entries = parse_log("sample.log")
    counts = count_fails(entries)
    print("Failed logins by IP:", counts)
    print("Brute-force suspects:", flag_brute_force(counts))
    print("Success after repeated fails:", success_after_fails(entries))
