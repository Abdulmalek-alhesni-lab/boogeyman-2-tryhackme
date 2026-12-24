# THM — Boogeyman 2 Writeup

<img width="666" height="270" alt="image" src="https://github.com/user-attachments/assets/ba965404-e799-4a10-aff4-91ed3aac1a64" />

## Scenario

## Maxine, a Human Resource Specialist working for Quick Logistics LLC, received an application from one of the open positions in the company. Unbeknownst to her, the attached resume was malicious and compromised her workstation.

<img width="1100" height="678" alt="image" src="https://github.com/user-attachments/assets/3de0bb09-17b5-4ad1-b67e-17439299706d" />

**The security team was able to flag some suspicious commands executed on the workstation of Maxine, which prompted the investigation. Given this, you are tasked to analyse and assess the impact of the compromise.**

## Spear-phishing Human Resources

### Q1. What email was used to send the phishing email?

**Answer: [westaylor23@outlook.com](mailto:westaylor23@outlook.com)**

**Steps:** Shown in the email below

<img width="1100" height="499" alt="image" src="https://github.com/user-attachments/assets/3799a144-5bcd-4d22-b8fe-50968ce9e67a" />

### Q2. What is the email of the victim employee?

**Answer: [maxine.beck@quicklogisticsorg.onmicrosoft.com](mailto:maxine.beck@quicklogisticsorg.onmicrosoft.com)**

**Steps:** Shown in the email above

### Q3. What is the name of the attached malicious document?

**Answer: Resume_WesleyTaylor.doc**

**Steps:** Shown in the email above

### Q4. What is the MD5 hash of the malicious attachment?

**Answer: 52c4384a0b9e248b95804352ebec6c5b**

**Steps:** After copying the file onto the VM, I navigated to the Artefacts directory and used “md5sum” to get the hash.

<img width="1060" height="154" alt="image" src="https://github.com/user-attachments/assets/2b7f8d63-a98d-4666-8c87-50bc92871c29" />


### Q5. What URL is used to download the stage 2 payload based on the document’s macro?

**Answer:** [https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.png](https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.png)

<img width="1100" height="599" alt="image" src="https://github.com/user-attachments/assets/d18b19aa-fea4-4069-a870-301607c45c8c" />


**Steps:** Used the olevba tool on the document.

### Q6. What is the name of the process that executed the newly downloaded stage 2 payload?

**Answer: wscript.exe**

**Steps:** This process is shown as the executor in the screenshot above.

### Q7. What is the full file path of the malicious stage 2 payload?

**Answer: C:\ProgramData\update.js**

**Steps:** This is also shown next to the process in the screenshot above.


### Q8. What is the PID of the process that executed the stage 2 payload?

**Answer: 4260**

**Steps:** For this question I started using the volatility framework against the dumped artefact. I used the windows pstree plugin to list processes, and grep to filter for wscript.exe

<img width="1100" height="54" alt="image" src="https://github.com/user-attachments/assets/3fc868f9-81c2-4578-b9b3-ffddac2be9d8" />

### Q9. What is the parent PID of the process that executed the stage 2 payload?

**Answer: 1124**

**Steps:** Used the same command without grep, this allowed me to see the parent process above wscript.exe

<img width="1100" height="145" alt="image" src="https://github.com/user-attachments/assets/189cb204-fee4-4b1d-bf9f-e833ca3085a5" />


### Q10. What URL is used to download the malicious binary executed by the stage 2 payload?

**Answer:** [https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe](https://files.boogeymanisback.lol/aa2a9c53cbb80416d3b47d85538d9971/update.exe)

**Steps:** We found this in question five.

### Q11. What is the PID of the malicious process used to establish the C2 connection?

**Answer: 6216**

**Steps:** Based on the URL, we discovered “update.exe” as the malicious process so I searched for that within the process list.

<img width="1100" height="191" alt="image" src="https://github.com/user-attachments/assets/cbf61af5-4d17-4258-9f7b-cd2969cd82df" />

### Q12. What is the full file path of the malicious process used to establish the C2 connection?

**Answer: C:\Windows\Tasks\updater.exe**

**Steps:** Used volatility and the windows cmdline plugin to see the path. “vol -f WKSTN-2961.raw windows.cmdline.CmdLine”

<img width="1100" height="87" alt="image" src="https://github.com/user-attachments/assets/0eec1e09-8aeb-44e5-8104-d602002b61fc" />


### Q13. What is the IP address and port of the C2 connection initiated by the malicious binary? (Format: IP address:port)

**Answer:&#x20;**&#x31;28.199.95.189:8080

**Steps:** Used volatility and the netscan plugin. Once the results appeared, I looked for updater.exe.

<img width="2000" height="95" alt="image" src="https://github.com/user-attachments/assets/3a8506d5-f5c0-487d-89c9-ed2e8143498b" />

### Q14. What is the full file path of the malicious email attachment based on the memory dump?

**Answer: C:\Users\maxine.beck\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\WQHGZCFI\Resume_WesleyTaylor (002).doc**

<img width="2000" height="68" alt="image" src="https://github.com/user-attachments/assets/eb6366ca-89f9-45e3-a81d-01230181a03d" />

**Steps:** This was also found in the windows cmdline plugin prompt

### Q15. The attacker implanted a scheduled task right after establishing the c2 callback. What is the full command used by the attacker to maintain persistent access?

**Answer:**

```text
schtasks /Create /F /SC DAILY /ST 09:00 /TN Updater /TR ‘C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NonI -W hidden -c \”IEX ([Text.Encoding]\::UNICODE.GetString([Convert]\::FromBase64String((gp HKCU:\Software\Microsoft\Windows\CurrentVersion debug).debug)))\”’
```

**Steps:** This one was a little challenging, but the first thing I did is dump the memory file using vol -f WKSTN-2961.raw windows.memmap — dump — pid 6216.

I then used “strings WKSTN-2961.raw | grep schtasks” to find potential schedule tasks, which is where I found the answer.

<img width="1100" height="235" alt="image" src="https://github.com/user-attachments/assets/c0bbd520-a715-4dc6-8f7b-11f833da9621" />

## Original Source

https://medium.com/@shamarisaac.se/thm-boogeyman-2-writeup-850ba4c508e0

## Attribution

A huge credit to Shamar Isaac for creating the
original documentation featured in this repository!

I have completed this learning path myself and am
sharing these materials here as evidence of my course
completion and to track my personal learning journey.
