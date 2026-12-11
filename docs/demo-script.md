# Demonstration

1. Start both services using the README. Choose Sample replay when the capture driver is unavailable. Explain that the sample is synthetic.
2. Start capture and wait several seconds. Show changing packet counts, traffic rates and exclusive protocol categories.
3. Open Live capture, select TCP, then select a packet timestamp. Explain Ethernet, IP and transport fields. Payloads are not retained.
4. Open Endpoints. Compare sent/received totals and explain IP endpoints versus physical devices.
5. Open Diagnostics and run the default loopback ping. Add an authorized gateway IP in Settings while capture is stopped to demonstrate local connectivity testing.
6. Inspect informational endpoint alerts. To demonstrate traffic alerts, stop capture, lower the traffic threshold and sustained duration in Settings, then restart replay. Restore thresholds afterward.
7. Stop capture. Open Sessions, inspect the summary, and download masked CSV.

For an authorized live demo, install Npcap, restart the backend, choose the host's active interface, then generate normal DNS, ping and web traffic. Explain the interface's visibility limitations and that encrypted content cannot be read.
