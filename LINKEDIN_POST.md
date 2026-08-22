🛡️ New project: I attacked a Windows box… then caught myself doing it. 🔴🔵

I built a mini Red Team vs. Blue Team lab to practice the full SOC detection loop — from attacker action to analyst alert.

🔴 Red Team (the attack)
→ Scanned the target with Nmap, found RDP exposed on port 3389
→ Used Hydra + the rockyou.txt wordlist to brute-force the login
→ Cracked valid credentials in seconds ⚡

🔵 Blue Team (the detection)
→ Shipped Windows Security logs to Splunk with the Universal Forwarder
→ Wrote SPL to detect the brute-force pattern using Event ID 4625 (failed logon)
→ Correlated 4625 → 4624 to prove a *successful* compromise
→ Built a dashboard + a real-time alert to fire the moment it happens

📊 The result: 107 failed logins followed by 1 success from a single IP — a textbook brute-force, detected end-to-end.

Biggest takeaway: understanding how an attacker moves is what lets you write detections that actually work. You can't defend what you don't understand. 💡

🔗 Full write-up, SPL queries, forwarder configs & screenshots on GitHub:
👉 [PASTE-YOUR-REPO-URL-HERE]

(Done entirely in an isolated lab I own — for educational & defensive purposes only.)

#CyberSecurity #BlueTeam #RedTeam #SOC #Splunk #SIEM #DetectionEngineering #ThreatDetection #InfoSec #Hydra #WindowsSecurity #IncidentResponse #CyberDefense #HomeLab #SecurityAnalyst #Learning
