#!/usr/bin/env python3
"""
loader_spec.py - ATT&CK ground truth for the 20 loader reports S01-S20 (data/sample_loader), GT v2 policy.

Labelled by Claude from the report text only, WITHOUT looking at the pipeline's ATT&CK output for these
reports (blind to predictions). To be reviewed by the author. Each entry: technique id, list of
(verbatim evidence span, 1-based source line), reason. Names are filled from ATT&CK 18.1 by build().

    python data/ground_truth/loader_spec.py      # writes S01.json ... S20.json, manifest + summary rows
"""
from __future__ import annotations

import csv
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE.parent
ATTACK = DATA.parent / "enterprise-attack-18.1.json"

REPORTS = {}


def report(rid, file, title, note, strict, review):
    REPORTS[rid] = {"file": file, "title": title, "note": note, "strict": strict, "review": review}


# ---------------------------------------------------------------- S01 Batloader
report("S01", "Batloader Malware Abuses Legitimate Tools, Uses Obfuscated JavaScript Files in Q4 2022 Attacks.txt",
       "Batloader / Water Minyades Q4 2022 (Trend Micro)",
       "Long capability report; malvertising, MSI/JS/Python stages, defence evasion.",
       [
           ("T1583.008", [("Water Minyades actors create malicious advertisements that abuse legitimate services such as Google Ads and Keitaro TDS.", 76)], "Malvertising."),
           ("T1608.006", [("distributed Batloader using SEO poisoning techniques", 40)], "SEO poisoning."),
           ("T1204.002", [("Victims are lured into installing a malicious file from the fake website.", 77)], "User runs the installer."),
           ("T1027.001", [("Batloader is usually inflated to a very large size by being bundled to a legitimate installer file.", 11)], "Binary padding / inflated size."),
           ("T1082", [("It checks for environment artifacts such as the user, computer name, and if it is domain-joined.", 12)], "Host fingerprinting."),
           ("T1033", [("It checks for environment artifacts such as the user, computer name, and if it is domain-joined.", 12)], "User check."),
           ("T1562.001", [("attempt to stop services related to security software, such as Windows Defender", 14)], "Stops security software."),
           ("T1553.002", [("acquiring legitimate digital signatures for the MSI files", 16)], "Signed MSI files."),
           ("T1027", [("the malicious actors behind it have obfuscated the JavaScript files as an additional detection evasion measure", 99)], "Script obfuscation."),
           ("T1140", [("to elevate privileges and decrypt malicious payloads", 21)], "Gpg4win decrypts payloads."),
           ("T1105", [("will be downloaded by these scripts", 17)], "Scripts download further components."),
           ("T1218.007", [("the first-stage payload of the campaign is usually an MSI file bundled with custom action scripts", 17)], "Malicious MSI packages."),
           ("T1218.005", [("These scripts can be executed by MSHTA.exe", 78)], "Mshta proxy execution."),
           ("T1059.001", [("abuse a legitimate installer file via a custom action PowerShell script", 89)], "PowerShell custom action."),
           ("T1059.003", [("the custom action \"checkforupdate.bat\" will be executed", 93)], "Batch script."),
           ("T1059.007", [("Water Minyades actors switched to using JavaScript files instead of MSI files as the initial Batloader payload", 95)], "JavaScript first stage."),
           ("T1059.006", [("the malicious file that it executed in the end is a Python script protected with PyArmor", 108)], "Python script."),
           ("T1036.005", [("a trojanized Chat Mapper installer masquerading as an Anydesk.msi installer", 109)], "Masquerades as AnyDesk installer."),
           ("T1219", [("It can also drop legitimate remote management tools, such as Syncro and Atera.", 18)], "Remote management tools."),
       ],
       [
           ("T1656", [("Batloader usually arrives via malicious websites that impersonate legitimate software or applications.", 46)], "Brand impersonation via fake sites."),
           ("T1134", [("Batloader abuses legitimate tools like NirCmd.exe and Nsudo.exe to escalate privileges.", 15)], "Privilege escalation method not detailed."),
           ("T1608.001", [("abusing legitimate file sharing services to host malware payloads", 16)], "Payload staging on file sharing services."),
           ("T1027.002", [("Use of PyArmor tool to obfuscate Batloader Python script", 107)], "PyArmor protection; packing vs obfuscation unclear."),
           ("T1027.009", [("executing signed DLL files with appended malicious scripts", 40)], "PE polyglot with appended script."),
           ("T1583.001", [("Based on the distribution domains used in this campaign", 100)], "Domains used; acquisition not described."),
           ("T1486", [("Initial Batloader infections were observed to have led to Cobalt Strike deployments and Royal ransomware infections.", 41)], "Follow-on ransomware; encryption not described."),
       ])

# ---------------------------------------------------------------- S02 Gootkit loader
report("S02", "Gootkit Loader Actively Targets Australian Healthcare Industry.txt", "Gootkit loader against Australian healthcare (Trend Micro)",
       "SEO poisoning, JS/scheduled task/PowerShell chain, DLL side-loading of Cobalt Strike, discovery and credential access.",
       [
           ("T1608.006", [("Gootkit leveraged SEO poisoning for its initial access", 3)], "SEO poisoning."),
           ("T1584.004", [("look like legitimate WordPress sites that have been compromised and abused", 26)], "Compromised WordPress sites host the lure."),
           ("T1204.002", [("After the user downloads the malicious ZIP file and the JS inside it is executed", 34)], "User runs the JS."),
           ("T1059.007", [("The JS file registered in the scheduled task will be called by wscript.exe", 34)], "JavaScript via wscript."),
           ("T1053.005", [("The goal of the first stage of infection is to set a scheduled task for persistence.", 33)], "Scheduled task."),
           ("T1059.001", [("A process launched from a scheduled task runs a PowerShell script", 42)], "PowerShell."),
           ("T1105", [("retrieves files for subsequent engagement from the server", 42)], "Downloads next stage."),
           ("T1027", [("this newly dropped JS file is also heavily obfuscated", 36)], "Obfuscated JS."),
           ("T1027.001", [("The large number of bytes is filled with a string of characters.", 37)], "Padded 50 MB script."),
           ("T1574.001", [("loads libvlc.dll with its function as a module related to Cobalt Strike with the DLL sideloading technique", 49)], "DLL side-loading."),
           ("T1036.005", [("The file name msdtc.exe impersonates the name of a legitimate Windows component", 48)], "Masquerades as msdtc.exe."),
           ("T1036.003", [("msdtc.exe (renamed “VLC Media Player” and a legitimate file)", 15)], "Renamed legitimate VLC binary."),
           ("T1055", [("became the host to malicious code execution through process injection", 53)], "Process injection."),
           ("T1087.002", [("PSHound.ps1: Detected as HackTool.PS1.BloodHound.C for SharpHound and executed via Cobalt Strike.", 59)], "SharpHound AD enumeration."),
           ("T1558.003", [("contains Kerberos hashes for several accounts", 65)], "Kerberos ticket hashes dumped."),
       ],
       [
           ("T1189", [("Sites that direct users to download malicious files due to SEO poisoning", 26)], "User-initiated download, not a drive-by exploit."),
           ("T1071.001", [("Thereafter, C&C access is performed from the PowerShell.", 40)], "Web C2 implied by WordPress servers."),
           ("T1046", [("Multiple outbound connections to internal machines toward ports 389, 445, and 3268", 61)], "Port connections; scanning not stated."),
           ("T1588.002", [("manipulated it as a part of Cobalt Strike", 14)], "Cobalt Strike use."),
           ("T1482", [("Port 389, 3268: LDAP ports", 63)], "LDAP/GC access; trust discovery not stated."),
       ])

# ---------------------------------------------------------------- S03 signed rootkit loader
report("S03", "Hunting for A New Stealthy Universal Rootkit Loader.txt", "WHQL-signed universal rootkit loader (Trend Micro)",
       "Kernel rootkit report: signed driver, DGA C2, in-memory driver loading, registry storage, Defender tampering, traffic redirection.",
       [
           ("T1014", [("this turned out to be a novel piece of a signed rootkit", 1)], "Kernel rootkit."),
           ("T1553.002", [("abusing WHQL to have a valid signature on a malicious driver", 8)], "Malicious driver signed via WHQL."),
           ("T1027.002", [("some samples obfuscated with VMProtect", 24)], "VMProtect-protected samples."),
           ("T1112", [("the driver disables the User Account Control (UAC) and Secure Desktop mode by editing the registry", 27)], "Registry modification."),
           ("T1568.002", [("It uses a Domain Generating Algorithm (DGA) algorithm to generate different domains", 30)], "DGA."),
           ("T1008", [("If it fails to resolve an address, it connects directly to fallout IPs that are hard coded inside the driver.", 30)], "Fallback IPs."),
           ("T1105", [("The first-stage driver connects to C&C sever to download second-stage driver", 43)], "Downloads plug-ins."),
           ("T1140", [("It decodes and decrypts the received data", 33)], "Decodes/decrypts received plug-ins."),
           ("T1620", [("It loads the received kernel drivers to the memory directly without writing it to the disk", 34)], "Loads drivers from memory."),
           ("T1027.011", [("writes them to registry path “\\Registry\\Machine\\Software\\PtMyMem”", 39)], "Driver stored in the registry."),
           ("T1070.004", [("After that, it deletes the file “C:\\WINDOWS\\System32\\drivers\\687ae09e.sys” from the disk", 39)], "Deletes the driver file."),
           ("T1543.003", [("it creates a service with the name “BaohuName” that will run when the system starts again", 41)], "Service for persistence."),
           ("T1562.001", [("The main objective of this driver is to stop Windows Defender software.", 49)], "Disables Defender."),
           ("T1546.012", [("adds an entry for all Windows Defender processes in the “Image File Execution Options” registry", 50)], "IFEO entries."),
           ("T1557", [("redirecting web browsing traffic to a remote proxy machine", 52)], "Victim traffic redirected through attacker proxy."),
           ("T1553.004", [("they both have the capability to install a custom root certificate to redirect HTTPS traffic", 91)], "Installs root certificate."),
       ],
       [
           ("T1548.002", [("disables the User Account Control (UAC) and Secure Desktop mode", 27)], "UAC disabled; bypass not described."),
           ("T1095", [("creates a TCP socket for communication", 30)], "Raw TCP from kernel; protocol not detailed."),
           ("T1185", [("it injects a JavaScript inside the browser that, based on the URL, might redirect it to another server", 53)], "Browser script injection for redirection."),
           ("T1195.002", [("One of the suspected entry points for these infections was a trojanized Chinese game", 93)], "Suspected only."),
       ])

# ---------------------------------------------------------------- S04 NetDooka / PrivateLoader
report("S04", "NetDooka Framework Distributed via PrivateLoader Malware as Part of Pay-Per-Install Service.txt",
       "NetDooka framework via PrivateLoader (Trend Micro)",
       "Loader, dropper, protection driver and RAT analysis.",
       [
           ("T1204.002", [("The infection starts when a user inadvertently downloads PrivateLoader, usually through pirated software downloads", 9)], "User runs pirated software."),
           ("T1105", [("after which it downloads another malware from the remote server", 10)], "Downloads next stage."),
           ("T1497.001", [("The loader then performs certain checks to ensure that it is not running in a virtual environment", 10)], "VM checks."),
           ("T1140", [("a dropper component that is responsible for decrypting and executing the loader component", 9)], "Decrypts payloads."),
           ("T1027.009", [("The dropper component is a small .NET binary responsible for decrypting and executing a payload it has embedded.", 43)], "Embedded payloads."),
           ("T1518.001", [("queries the registry to automatically identify the antivirus products available in order to uninstall them", 33)], "AV discovery."),
           ("T1562.001", [("it blocks antivirus vendor domains by modifying the hosts file", 37)], "Uninstalls AV, blocks AV domains."),
           ("T1564.003", [("CreateProcessA with the “create_no_window” flag", 33)], "Hidden window / virtual desktop."),
           ("T1070.004", [("deletes itself using the following command", 37)], "Self-deletion."),
           ("T1543.003", [("the loader creates a service to install the driver", 39)], "Driver service."),
           ("T1053.005", [("the loader creates the following scheduled task for the downloaded dropper", 40)], "Scheduled task."),
           ("T1480.002", [("In case it finds the same mutex in the system, it exits.", 60)], "Mutex guardrail."),
           ("T1095", [("NetDookaRAT uses a custom protocol to communicate with the C&C server", 63)], "Custom TCP protocol."),
           ("T1082", [("gathering system information", 11)], "System information."),
           ("T1113", [("taking screenshots", 11)], "Screenshots."),
           ("T1056.001", [("logging keystrokes on the infected machine", 58)], "Keylogging."),
           ("T1498", [("performing distributed denial-of-service (DDoS) attacks", 58)], "DDoS."),
           ("T1123", [("Microphone capture", 103)], "Microphone."),
           ("T1125", [("Capture webcam", 109)], "Webcam."),
       ],
       [
           ("T1014", [("The driver component acts as a kernel-level protection for the RAT component.", 49)], "Kernel protection of files/processes; hiding not described."),
           ("T1059", [("starting a remote shell", 11)], "Remote shell; interpreter not named."),
           ("T1555.003", [("grabbing browser data", 11)], "Browser data; credentials not explicit."),
           ("T1219", [("Start virtual network computing (VNC)", 106)], "VNC/HVNC remote control."),
           ("T1036.005", [("Downloads the dropper component and renames it to reloadbitex.exe", 27)], "Benign-looking names; intent not stated."),
           ("T1041", [("Send file", 85)], "File sending over C2 implied."),
       ])

# ---------------------------------------------------------------- S05 RustyBuer
report("S05", "New_Variant_of_Buer_Loader_Written_in_Rust.txt", "RustyBuer loader (Proofpoint)",
       "Loader report with delivery, persistence, anti-analysis and C2 details.",
       [
           ("T1566.001", [("Malicious Excel attachment distributing RustyBuer", 13)], "Phishing emails carry malicious document attachments."),
           ("T1566.002", [("They contained a link to a malicious Microsoft Word or Excel document download", 3)], "Emails link to the malicious document download."),
           ("T1656", [("the emails purported to be from DHL Support", 3)], "Emails impersonate DHL Support."),
           ("T1204.002", [("required user interaction to initiate the infection", 14)], "User must open the document and enable the macro."),
           ("T1059.005", [("used macros to drop the new malware variant", 3)], "Office macro drops the loader."),
           ("T1218.011", [("rundll32.exe shell32.dll,ShellExec_RunDLL C:\\ProgramData\\OfficeSignCheck.exe", 16)], "Rundll32 proxy execution of the dropped executable."),
           ("T1547.009", [("it establishes persistence by using a shortcut (.LNK) file which runs at startup", 17)], "Startup shortcut for persistence."),
           ("T1547.001", [("autorun - indicates whether to setup Registry RunOnce persistence for the payload", 72)], "RunOnce registry persistence for payloads."),
           ("T1497.001", [("Checks for virtual machines", 33)], "VM checks."),
           ("T1614.001", [("Checks locale to make sure the malware is not running in specific countries", 34)], "Locale / language check."),
           ("T1071.001", [("The C2 functions are handled via HTTP(S) POST requests.", 38)], "HTTP(S) C2."),
           ("T1573.001", [("RC4 decryption (the key used in the analyzed samples was", 46)], "C2 parameters RC4-encrypted."),
           ("T1132.001", [("Base64 decoding", 44)], "C2 data Base64 / hex encoded."),
           ("T1082", [("Windows version", 52), ("Architecture type", 53)], "Beacon carries system information."),
           ("T1033", [("User name", 59)], "Beacon carries the user name."),
           ("T1105", [("various options on how to download and execute a payload", 60)], "Downloads and executes further payloads."),
       ],
       [
           ("T1036.005", [("consistent naming conventions following the inclusion of “Office” in the dropped executable", 18)], "Office-like names; legitimacy imitation implied."),
           ("T1588.002", [("RustyBuer distributing Cobalt Strike Beacon as a second-stage payload", 23)], "Cobalt Strike use; acquisition not described."),
       ])

# ---------------------------------------------------------------- S08 TA416 PlugX
report("S08", "TA416_Goes_to_Ground_and_Returns_with_a_Golang_PlugX_Malware_Loader.txt", "TA416 Golang PlugX loader (Proofpoint)",
       "APT loader report: phishing, DLL side-loading, encrypted payload, run-key persistence, HTTP C2.",
       [
           ("T1566", [("renewed phishing activity that can be attributed to the Chinese APT group TA416", 4)], "Phishing campaign resumed."),
           ("T1672", [("spoofed email header from fields were observed that appear to imitate journalists", 4)], "Spoofed sender headers."),
           ("T1574.001", [("A legitimate Adobe executable used in the DLL Side-Loading of Hex.dll.", 9)], "DLL side-loading of hex.dll."),
           ("T1027.013", [("The encrypted PlugX malware payload.", 18)], "Payload stored encrypted on disk."),
           ("T1140", [("It then decrypts the payload, and finally executes the decrypted adobeupdate.dat.", 21)], "Loader decrypts the payload."),
           ("T1547.001", [("The following registry key is also created during this process which runs at startup establishing the malware’s persistence.", 21)], "Registry key run at startup."),
           ("T1620", [("The function of this shellcode is to write the PE DLL into RWX memory and begin execution at the beginning of the file.", 30)], "PE DLL loaded and run from memory."),
           ("T1071.001", [("hxxp://45.248.87[.]162/756d1598", 36)], "HTTP C2 URLs."),
       ],
       [
           ("T1036.005", [("regularly named adobeupdate.dat, as it is in this case", 20)], "Adobe-like file names; intent not stated."),
           ("T1204.002", [("the portable executable Adobelm.exe is executed", 6)], "User execution implied; delivery vector unknown."),
       ])

# ---------------------------------------------------------------- S06 Nozelesn / Emotet / Nymaim
report("S06", "Nozelesn and Emotet-Distributed Ransomware Loader.txt", "Emotet distributing Nymaim and Nozelesn (Trend Micro MDR)",
       "Incident investigation: phishing, macro/PowerShell download, injection, admin-share spread, ransomware.",
       [
           ("T1566.001", [("The typical Emotet infection chain begins with a spam email that contains a malicious document as an attachment.", 67)], "Malicious attachment."),
           ("T1566.002", [("Another variation of the Emotet-related spam campaign contains a link to an XML file.", 67)], "Link variant."),
           ("T1204.002", [("the malicious document file was opened in Microsoft Word", 15)], "User opened the document."),
           ("T1059.005", [("Once the attachment is opened, a macro executes then eventually calls PowerShell", 67)], "Macro execution."),
           ("T1059.001", [("Immediately after the malicious document was opened, PowerShell.exe was spawned.", 15)], "PowerShell."),
           ("T1105", [("This connected to various IP addresses and eventually created another file in the system named 942.exe.", 15)], "Downloads payloads."),
           ("T1055", [("It remained memory-resident through explorer.exe process injection.", 17)], "Process injection into explorer.exe."),
           ("T1021.002", [("A copy of indexerneutral.exe was being distributed as [8-digits].exe to \\\\{host}\\ADMIN$\\.", 27)], "ADMIN$ share."),
           ("T1570", [("Emotet’s ability to copy itself into multiple machines within the network via administrative share", 27)], "Copies itself to other hosts."),
           ("T1486", [("encrypted files with the file extension “.nozelesn” and included a ransom note", 26)], "Ransomware encryption."),
           ("T1036.008", [("XML files disguised as Word documents", 67)], "XML disguised as Word document."),
       ],
       [
           ("T1620", [("used fileless execution to load the ransomware to the machine’s memory", 26)], "Suspected only."),
       ])

# ---------------------------------------------------------------- S07 Spyder Loader
report("S07", "r00264__phase_1__securitycom__spyder_loader_malware_seen_in_recent_campaign_targeting_organizations_in_hong_kong.txt",
       "Spyder Loader in Operation CuckooBees (Symantec)",
       "Technical loader analysis; campaign background from earlier reports is not labelled strict.",
       [
           ("T1218.011", [("whenever an export is executed by rundll32.exe", 11)], "Loader export run through rundll32."),
           ("T1027.013", [("the content of encrypted_blob is encrypted using the AES algorithm in Ciphertext Feedback (CFB) mode", 12)], "Payload blobs stored AES-encrypted."),
           ("T1480.001", [("The encryption key is based on the name of an affected computer per GetComputerNameW() API", 13)], "Decryption key derived from the host name."),
           ("T1140", [("a copy of record storing blob_id 2, but decrypting the content of field encrypted_blob", 20)], "Loader decrypts the blobs."),
           ("T1489", [("Then it checks the status of service IKEEXT and stops the service, if running.", 23)], "Stops the IKEEXT service."),
           ("T1027", [("ChaCha20 algorithm encryption is also used to obfuscate one of the strings", 27)], "Encrypted string."),
           ("T1070.004", [("overwriting the content of the dropped wlbsctrl.dll file before deleting it", 27)], "Deletes dropped artefacts."),
           ("T1543.003", [("creates and starts a service named GeneralManintenanceWork for a file named data.dat", 36)], "Creates a Windows service."),
       ],
       [
           ("T1574.001", [("drops the decrypted content of blob_id 1 as the following file, before starting the service", 24)], "wlbsctrl.dll planted for IKEEXT; loading by the service only implied."),
           ("T1569.002", [("drops the decrypted content of blob_id 1 as the following file, before starting the service", 24)], "Service started to run the dropped DLL; implied."),
           ("T1003.001", [("We also saw Mimikatz being executed on victim networks", 36)], "Mimikatz run; dumping not described."),
           ("T1036.005", [("It is a modified copy of sqlite3.dll, with the following malicious export added", 9)], "Trojanised legitimate DLL name; masquerade implied."),
           ("T1040", [("Another sample installs and runs the below component of winpcap as a service", 37)], "WinPcap installed; sniffing not described."),
           ("T1082", [("collecting information about corrupted devices", 4)], "Quoted background from an earlier report."),
       ])

# ---------------------------------------------------------------- S10 ZLoader
report("S10", "ZLoader_Loads_Again_New_ZLoader_Variant_Returns.txt", "New ZLoader variant (Proofpoint)",
       "Banking malware/loader report with anti-analysis, C2, DGA and campaign delivery details.",
       [
           ("T1566.001", [("The messages contained PDF attachments", 86)], "Email attachments."),
           ("T1566.002", [("These emails contained URLs linking to a landing page", 92)], "Email links."),
           ("T1204.002", [("The document contained macros that, if enabled, would then download ZLoader", 92)], "User must enable macros."),
           ("T1059.005", [("The document utilized macros to download and execute ZLoader", 88)], "Office macros."),
           ("T1105", [("The “loader” component of ZLoader downloads the main component", 52)], "Downloads main component and modules."),
           ("T1027", [("junk code, constant obfuscation, Windows API function hashing, encrypted strings", 14)], "Obfuscation."),
           ("T1027.007", [("Another anti-analysis mechanism is Windows API (Application Programming Interface) function hashing.", 17)], "API hashing."),
           ("T1027.016", [("An example of junk code and constant obfuscation can be seen in Figure 1", 14)], "Junk code."),
           ("T1140", [("Figure 2 shows an example of the BaseConfig decryption function", 22)], "Config decryption."),
           ("T1071.001", [("ZLoader uses HTTP(S) POST requests for command and control.", 34)], "HTTP(S) C2."),
           ("T1573.001", [("The first layer is RC4 using the key from the BaseConfig.", 34)], "RC4-encrypted C2."),
           ("T1568.002", [("a backup domain generation algorithm (DGA) was added", 80)], "DGA."),
           ("T1539", [("user_cookies_get – steal cookies from web browsers", 70)], "Cookie theft."),
           ("T1555.003", [("The malware can also steal passwords and cookies stored in victim’s web browsers.", 2)], "Browser password theft."),
           ("T1185", [("person-in-the-browser mechanism to manipulate and steal user credentials", 77)], "Webinjects."),
           ("T1219", [("the malware can use the VNC (Virtual Network Computing) client it downloads to allow threat actors to connect to the victim’s system", 2)], "VNC remote access."),
           ("T1005", [("user_files_get – steal files", 73)], "Steals local files."),
       ],
       [
           ("T1204.001", [("The PDFs contained URLs linking to a Microsoft Word document", 88)], "User clicks a link inside the PDF; implied."),
           ("T1070.004", [("bot_uninstall – remove self", 69)], "Self-removal command; deletion not detailed."),
           ("T1656", [("utilized the branding of several invoicing software companies", 86)], "Brand impersonation in lures."),
       ])

# ---------------------------------------------------------------- S09 URSNIF / EMOTET / DRIDEX / BitPaymer
report("S09", "URSNIF, EMOTET, DRIDEX and BitPaymer Linked by Loader.txt", "Shared loader of URSNIF, EMOTET, DRIDEX and BitPaymer (Trend Micro)",
       "Short report; most behaviours are family background.",
       [
           ("T1140", [("the four payload decryption procedures were identical in data structures’ overview on the way they decrypted the actual PE payloads", 13)], "Loaders decrypt the PE payload."),
           ("T1027.002", [("the first figure of the disassembled PE packers had small differences", 13)], "Payloads are packed."),
           ("T1056.001", [("features a keylogger", 6)], "URSNIF keylogger."),
           ("T1555.003", [("steals credentials stored in browsers and applications", 6)], "Browser credential theft."),
       ],
       [
           ("T1185", [("through malicious attachments and HTML injections", 8)], "Web injects implied by 'HTML injections'."),
           ("T1566.001", [("through malicious attachments and HTML injections", 8)], "Malicious attachments; phishing not described."),
           ("T1021.001", [("via remote desktop protocol and other email-related techniques", 12)], "RDP mentioned as access vector without detail."),
           ("T1486", [("momentarily shutting down routine services for a high ransom", 12)], "Ransomware; encryption not described."),
           ("T1105", [("not only was DRIDEX dropping BitPaymer", 12)], "Payload delivery between families."),
       ])


# ================================================================ second batch S11-S20 (added 2026-11-14)
# Same dataset (Data_train/dataset/loader), "loader" in the name, families not already in S01-S10 or the KB
# scenarios, single-campaign reports.  BLISTER was dropped because it ends with its own ATT&CK technique list.
# Side stories about other, unrelated campaigns in the same article are labelled review, not strict.

# ---------------------------------------------------------------- S11 SmartLoader
report("S11", "AI-Assisted Fake GitHub Repositories Fuel SmartLoader and LummaStealer Distribution.txt",
       "SmartLoader via AI-generated fake GitHub repositories (Trend Micro)",
       "Fake repos, Lua/batch chain, AutoIt Lumma stage; the Oct-2024 campaign summary is review only.",
       [
           ("T1608.001", [("uses fake GitHub repositories to distribute SmartLoader", 3),
                          ("all the hyperlinks redirect to the malicious files that are strategically concealed in the releases section", 18)],
            "Malware staged on GitHub releases."),
           ("T1204.002", [("Upon execution, these files deploy SmartLoader", 9)],
            "User downloads and runs the ZIP content."),
           ("T1027", [("Malicious ZIP files contain obfuscated Lua scripts that execute harmful payloads upon extraction.", 5),
                      ("The only malicious component within the archive is an obfuscated Lua script", 14)], "Obfuscated Lua."),
           ("T1059.003", [("Launcher.bat: a batch file used to execute luajit.exe", 23), ("cmd /c copy /b", 50)], "Batch execution."),
           ("T1059.011", [("the batch file is specifically designed to launch luajit.exe, which in turn executes the Lua script concealed within userdata.txt", 24)],
            "Lua script run by LuaJIT."),
           ("T1105", [("It retrieves a file from GitHub, saving it as search.exe, which then executes LummaStealer.", 47),
                      ("encoded text files (l.txt and lmd.txt) that are downloaded from the GitHub links below", 48)], "Next stage downloaded."),
           ("T1027.001", [("SmartLoader is capable of inflating files upon loading the payload, increasing the file size to approximately 1GB.", 48)],
            "File inflation."),
           ("T1059.010", [("runs an encrypted AutoIt script hidden within Excel files", 47),
                          ("which is a misnamed AutoIT interpreter", 54)], "AutoIt script."),
           ("T1036.003", [("which is a misnamed AutoIT interpreter", 54)], "Renamed interpreter (Research.com)."),
           ("T1518.001", [("It will also perform multiple security software discovery commands via findstr such as:", 51)], "AV process discovery."),
           ("T1027.013", [("runs an encrypted AutoIt script hidden within Excel files", 47)], "Encrypted script file."),
           ("T1140", [("concatenating into one batch script, and executing it:", 49), ("cmd /c copy /b", 50)], "Parts concatenated with copy /b."),
           ("T1041", [("This communication channel is used to exfiltrate logs and other sensitive information harvested from the infected system.", 56)],
            "Exfiltration over C2."),
       ],
       [
           ("T1036", [("These repositories disguise malware as gaming cheats, cracked software, and system tools to deceive users.", 4)],
            "Lure disguise rather than artefact masquerading."),
           ("T1036.008", [("runs an encrypted AutoIt script hidden within Excel files", 47)], ".xls parts; file type not analysed."),
           ("T1185", [("it will perform browser debugging using this command before reaching out to its C&C server:", 54)],
            "Remote debugging port; purpose not stated."),
           ("T1555.003", [("threat actors can steal sensitive information like cryptocurrency wallets, two-factor authentication (2FA) extensions, login credentials", 6)],
            "Stated as possible outcome."),
           ("T1053.005", [("It establishes persistence via scheduled tasks while collecting system information.", 32)], "Earlier campaign summary."),
           ("T1082", [("It establishes persistence via scheduled tasks while collecting system information.", 32)], "Earlier campaign summary."),
           ("T1588.007", [("using AI-generated content to make fake repositories appear legitimate", 3)], "AI used for lures."),
       ])

# ---------------------------------------------------------------- S12 BazarLoader
report("S12", "BazarLoader Adds Compromised Installers, ISO to Arrival and Delivery Vectors.txt",
       "BazarLoader via compromised installers and ISO files (Trend Micro)",
       "Short report; trojanized VLC/TeamViewer installers, ISO with LNK + DLL, injection into Edge.",
       [
           ("T1204.002", [("As the installers load, it drops and executes a BazarLoader executable.", 5),
                          ("The LNK file uses a folder icon to deceive the user into double clicking the icon, enabling the file to run the enclosed BazarLoader DLL file.", 8)],
            "User runs installer / LNK."),
           ("T1036", [("The LNK file uses a folder icon to deceive the user into double clicking the icon", 8)], "LNK disguised as folder."),
           ("T1055", [("injects a copy of itself into a new suspended MS Edge process", 6),
                      ("then proceeds to spawn a suspended MS Edge process to inject itself into it", 9)], "Injection into Edge."),
           ("T1218.011", [("Rundll32.exe loads the malicious DLL and communicates with the C&C server", 9)], "rundll32 runs the DLL."),
       ],
       [
           ("T1195.002", [("we found compromised versions of VLC and TeamViewer packages bundled with BazarLoader", 4)],
            "Trojanized installers; delivery not identified."),
           ("T1055.012", [("injects a copy of itself into a new suspended MS Edge process", 6)], "Suspended process; hollowing not stated."),
       ])

# ---------------------------------------------------------------- S13 JSSLoader
report("S13", "JSSLoader_Recoded_and_Reloaded.txt",
       "JSSLoader rewritten in C++, TA543 campaigns (Proofpoint)",
       "Covers the 2019 .NET and 2021 C++ versions; e-mail links to TDS, VBS/WSF downloaders.",
       [
           ("T1566.002", [("the emails continue to contain links to a TDS landing page", 4),
                          ("The email contained URLs linking to a Keitaro TDS landing.", 41)], "Phishing links."),
           ("T1071.001", [("Its C&C used HTTPS requests with base64-encoded data:", 13)], "HTTPS C2."),
           ("T1132.001", [("Its C&C used HTTPS requests with base64-encoded data:", 13)], "Base64 C2 data."),
           ("T1082", [("has the functionality to profile infected machines", 6),
                      ("The initial C&C beacon contained verbose system information:", 15)], "System profiling."),
           ("T1547.001", [("persistence using a value name of", 27)], "Registry Run key persistence."),
           ("T1105", [("The VBS downloader would then download JSSLoader.", 37),
                      ("which then downloaded and executed the C++ version of JSSLoader", 41)], "Downloader stages."),
           ("T1059.005", [("a VBS downloader, hosted on SharePoint", 37)], "VBS downloader."),
           ("T1656", [("observed a TA543 campaign spoofing Intuit branding", 37),
                      ("observed a TA543 campaign spoofing UPS branding", 41)], "Brand impersonation in lures."),
           ("T1204.002", [("If executed, it downloaded an intermediate script", 41)], "User runs the WSF file."),
           ("T1608.001", [("a VBS downloader, hosted on SharePoint", 37),
                          ("the landing linked to the download of a Windows Scripting File (WSF) hosted on SharePoint", 41)], "Payloads staged on SharePoint."),
       ],
       [
           ("T1059.007", [("Its commands and functionality focused on executing a next stage executable or JavaScript:", 17)], "Capability only."),
           ("T1586", [("The threat actor used a likely compromised account for an email marketing service", 37)], "Hedged ('likely')."),
           ("T1204.001", [("The TDS would direct the user to the download another file", 37)], "Click implied."),
       ])

# ---------------------------------------------------------------- S14 WikiLoader
report("S14", "Out_of_the_Sandbox_WikiLoader_Digs_Sophisticated_Evasion.txt",
       "WikiLoader (Proofpoint)",
       "TA544/TA551 campaigns; macro/OneNote/JS delivery, packed loader, syscalls, Wikipedia check, Discord stages.",
       [
           ("T1566.001", [("Campaigns began with emails containing either Microsoft Excel attachments, Microsoft OneNote attachments, or PDF attachments.", 12)],
            "Phishing attachments."),
           ("T1059.005", [("The Microsoft Excel attachments contained characteristic VBA macros which, if enabled by the recipient, would download and execute", 14)],
            "VBA macros."),
           ("T1204.002", [("The Microsoft Excel attachments contained characteristic VBA macros which, if enabled by the recipient, would download and execute", 14),
                          ("If the JavaScript was executed by the recipient", 20)], "Recipient runs the content."),
           ("T1059.007", [("If the JavaScript was executed by the recipient, it led to the download and execution of the packed downloader, WikiLoader.", 20)],
            "JavaScript stage."),
           ("T1059.003", [("The OneNote attachments contained a hidden CMD file behind an", 19)], "CMD file in OneNote."),
           ("T1656", [("which began with emails containing a Microsoft Excel attachment spoofing the Italian Revenue Agency", 14),
                      ("The campaign spoofed an Italian courier service", 16)], "Impersonation of agency / courier."),
           ("T1105", [("would download and execute a new unidentified downloader", 14),
                      ("would lead to the installation of WikiLoader which subsequently downloaded Ursnif", 16)], "Stages downloaded."),
           ("T1027.002", [("it led to the download and execution of the packed downloader, WikiLoader", 20),
                          ("Stage 1 is the packed DLL.", 27)], "Packed loader."),
           ("T1027", [("The first stage of WikiLoader is highly obfuscated.", 29),
                      ("WikiLoader obfuscates its control flow", 31)], "Control-flow obfuscation."),
           ("T1106", [("WikiLoader also uses indirect syscalls in an attempt to evade endpoint detection and response (EDR) solutions and sandbox hooks", 29)],
            "Indirect syscalls."),
           ("T1622", [("a flag is passed to hide the thread from a debugger", 35)], "Hides thread from debugger."),
           ("T1140", [("which was decrypted earlier via a single byte XOR key", 37),
                      ("decrypts it via the XOR key and transfers execution", 40),
                      ("The strings in the following steps are decoded by skipping over every even character", 44)], "Decryption / decoding of stages."),
           ("T1497.001", [("The loader makes an HTTPS request to Wikipedia.com", 44),
                          ("If a valid response is returned, the malware terminates.", 44)], "Connectivity / fake-DNS checks."),
           ("T1497.003", [("additional stalling mechanisms used in an attempt to evade automated analysis", 16),
                          ("Implemented more busy loops", 74)], "Stalling loops."),
           ("T1608.001", [("Rather the actors uploaded the sample in any Discord chat and copied the link to the attachment.", 48)],
            "Next stage hosted on Discord CDN."),
           ("T1071.001", [("host information is gathered and sent via HTTP cookies", 61)], "HTTP(S) C2."),
           ("T1041", [("Cookies are exfiltrated from the loader which contain basic host information", 81)], "Host info sent over C2."),
           ("T1071.005", [("The second filename is pulled via the MQTT protocol rather than reaching the compromised webhosts", 80)], "MQTT."),
           ("T1070.004", [("Started deleting artifacts from file download", 76)], "Deletes download artefacts."),
       ],
       [
           ("T1055.003", [("uses a combination of NtGetContextThread and NtSetContextThread to modify the instruction pointer to point to the decrypted shellcode", 35)],
            "Own thread, not another process."),
           ("T1102.001", [("The response page has a comment containing the string", 48)], "Encoded path on compromised hosts."),
           ("T1584.004", [("it appeared as if these sites were compromised hosts", 61)], "Hedged."),
           ("T1082", [("These cookies contain basic host information", 61)], "Content not detailed."),
           ("T1620", [("Shellcode stages are written byte by byte via NtWriteVirtualMemory rather than a single pass", 83)], "In-memory shellcode."),
       ])

# ---------------------------------------------------------------- S15 ChromeLoader
report("S15", "r00291__phase_1__unknown__chromeloader_new_stubborn_malware_campaign.txt",
       "ChromeLoader variants (Palo Alto Networks Unit 42)",
       "Malvertising, ISO / DMG droppers, scheduled PowerShell, malicious Chrome extension; Windows and macOS.",
       [
           ("T1583.008", [("a user is enticed to download a torrent or a cracked video game through malvertising campaigns on ad sites and social media platforms", 13)],
            "Malvertising."),
           ("T1204.002", [("The user downloads the ISO image, mounts it by double-clicking and executes content contained in the mounted ISO image.", 13),
                          ("The victim launches CS_installer.exe by double-clicking it.", 16)], "User executes ISO content."),
           ("T1564.001", [("Most files in this directory are hidden", 15)], "Hidden files in the ISO."),
           ("T1053.005", [("This code creates a scheduled task configured to execute a malicious base64 encoded PowerShell command every ten minutes.", 17)],
            "Scheduled task."),
           ("T1059.001", [("This code creates a scheduled task configured to execute a malicious base64 encoded PowerShell command every ten minutes.", 17),
                          ("launching another encoded PowerShell command", 54)], "PowerShell."),
           ("T1027.010", [("execute a malicious base64 encoded PowerShell command", 17),
                          ("The URL hosting the Chrome extension is hardcoded in the obfuscated PowerShell command", 24)], "Encoded / obfuscated commands."),
           ("T1140", [("unscrambled by the following predefined function below in Figure 7, which applies simple character replacement", 18),
                      ("then decoded and executed by the bash script using OpenSSL", 47)], "Descrambling / decoding."),
           ("T1176.001", [("for downloading and loading a malicious browser extension into the user", 20)], "Malicious Chrome extension."),
           ("T1105", [("The scheduled task is using the malware to download a malicious Chrome extension", 24),
                      ("this dropper downloads a payload from its installation server", 64)], "Downloads the extension."),
           ("T1027", [("This script uses various obfuscation techniques to hide its purpose and malicious code.", 29)], "Obfuscated JavaScript."),
           ("T1185", [("The extension installs a listener, which allows it to intercept every outgoing request", 40)], "Intercepts browser requests."),
           ("T1041", [("the extension will send the search details to the C2", 40)], "Search data sent to C2."),
           ("T1059.004", [("containing several files, including one bash script", 46)], "macOS bash dropper."),
           ("T1059.003", [("The .lnk file simply runs a batch script named resources.bat", 53)], "Batch script."),
           ("T1547.001", [("which is eventually stored into a registry run key by the batch script, making the infection persistent", 53)], "Run key."),
           ("T1047", [("The PowerShell process executed WMI queries, used for installing a new scheduled task", 54)], "WMI."),
           ("T1059.010", [("It used AutoHotKey (AHK)-compiled executables", 8),
                          ("This malware was an executable file written using AutoHotKey (AHK)", 61)], "AutoHotKey dropper."),
       ],
       [
           ("T1584.004", [("is redirected to a compromised website that presents an ISO image", 13)], "Who compromised the site is not stated."),
           ("T1036.004", [("The task name is constructed from the Chrome string concatenated with a random suffix", 17)], "Intent not stated."),
           ("T1036", [("the extension claims to be legitimate and harmless", 26)], "Extension metadata disguise."),
       ])

# ---------------------------------------------------------------- S16 TA571 IcedID
report("S16", "Security_Brief_TA571_Delivers_IcedID_Forked_Loader.txt",
       "TA571 delivers the Forked IcedID loader (Proofpoint)",
       "Very short brief; 404 TDS links, password-protected zip, VBS, regsvr32.",
       [
           ("T1566.002", [("The emails contained 404 TDS URLs linking to the download of a password-protected zip archive with the password listed in the email.", 3)],
            "Phishing links."),
           ("T1027.013", [("a password-protected zip archive with the password listed in the email", 3)], "Password-protected archive."),
           ("T1204.002", [("The VBS script, if double clicked by the user", 5)], "User runs the VBS."),
           ("T1059.005", [("The zip file contained a VBS script and a benign text file.", 5)], "VBS."),
           ("T1218.010", [("ran an embedded IcedID Forked loader with regsvr32", 5)], "regsvr32."),
           ("T1027.009", [("ran an embedded IcedID Forked loader", 5)], "Embedded loader."),
           ("T1105", [("The loader in turn downloaded the IcedID bot.", 5)], "Downloads the bot."),
       ],
       [
           ("T1586.002", [("Emails in the campaigns purported to be replies to existing threads. This is known as thread hijacking.", 3)],
            "Thread hijacking; compromised mailboxes not stated."),
           ("T1204.001", [("URLs linking to the download", 3)], "Click implied."),
       ])

# ---------------------------------------------------------------- S17 CastleLoader
report("S17", "phase_5__thn__castleloader_malware_infects_469_devices_using_fake_github_repos_and_clickfix_phishing.txt",
       "CastleLoader / CastleBot (The Hacker News, PRODAFT and IBM X-Force)",
       "News article; ClickFix, fake GitHub repos, packing and dead code, SEO poisoning.",
       [
           ("T1204.004", [("tricking users into copying and executing PowerShell commands that activate the infection chain", 13)], "ClickFix."),
           ("T1059.001", [("tricking users into copying and executing PowerShell commands that activate the infection chain", 13)], "PowerShell."),
           ("T1027.002", [("It employs dead code injection and packing techniques to hinder analysis", 10)], "Packing."),
           ("T1027.016", [("It employs dead code injection and packing techniques to hinder analysis", 10)], "Dead code injection."),
           ("T1105", [("downloads target modules, and executes them", 10),
                      ("connects to the C2 server in order to fetch and execute the next-stage malware", 12)], "Next stage download."),
           ("T1027.009", [("CastleLoader payloads are distributed as portable executables containing an embedded shellcode", 12)], "Embedded shellcode."),
           ("T1608.001", [("CastleLoader leverages fake GitHub repositories mimicking legitimate tools as a distribution vector", 15)],
            "Malware staged on GitHub."),
           ("T1608.006", [("Victims are directed to the bogus domains through Google searches", 14),
                          ("SEO poisoning and GitHub repositories impersonating legitimate software", 24)], "SEO poisoning."),
           ("T1497", [("Researchers also observed elements of anti-sandboxing and obfuscation", 20)], "Anti-sandbox."),
           ("T1204.002", [("luring unsuspecting users into launching the infection themselves", 25)], "User runs trojanized installer."),
       ],
       [
           ("T1036", [("fake GitHub repositories opened under the names of legitimate applications", 8)], "Lure naming."),
           ("T1583.001", [("domains posing as software development libraries, videoconferencing platforms, browser update notifications", 13)],
            "Registration not stated."),
           ("T1140", [("After unpacking itself at runtime", 10)], "Part of packing."),
           ("T1082", [("Information gathered from the infected machine allows operators to easily filter victims", 26)], "Content not detailed."),
       ])

# ---------------------------------------------------------------- S18 QuirkyLoader
report("S18", "phase_6__thn__hackers_using_new_quirkyloader_malware_to_spread_agent_tesla_asyncrat_and_snake_keylogger.txt",
       "QuirkyLoader (The Hacker News, IBM X-Force)",
       "News article; spam with archive, DLL side-loading, process hollowing. Lines 16-22 cover unrelated phishing kits (review).",
       [
           ("T1566.001", [("being used to deliver via email spam campaigns", 7),
                          ("These emails feature a malicious archive, which contains a DLL, an encrypted payload, and a real executable.", 9)],
            "Spam with malicious archive."),
           ("T1574.001", [("The actor uses DLL side-loading, a technique where launching the legitimate executable also loads the malicious DLL", 10)],
            "DLL side-loading."),
           ("T1055.012", [("This is achieved by using process hollowing to inject the malware into one of the three processes", 11)], "Process hollowing."),
           ("T1140", [("This DLL, in turn, loads, decrypts, and injects the final payload into its target process.", 10)], "Decrypts payload."),
           ("T1027.013", [("an encrypted payload", 9)], "Encrypted payload file."),
       ],
       [
           ("T1204.002", [("launching the legitimate executable also loads the malicious DLL", 10)], "User launch implied."),
           ("T1027", [("making the resulting binary appear as though it were written in C or C++", 15)], "AOT compilation."),
           ("T1056.001", [("which is capable of stealing sensitive information from popular web browsers, keystrokes, and clipboard content", 13)],
            "Payload family capability."),
           ("T1566.002", [("PoisonSeed employs spear-phishing emails embedding malicious links", 21)], "Unrelated campaign in the same article."),
           ("T1056.003", [("allowing the threat actors to capture submitted credentials and then relay them to the service", 22)],
            "Unrelated campaign in the same article."),
       ])

# ---------------------------------------------------------------- S19 RONINGLOADER
report("S19", "phase_9__thn__dragon_breath_uses_roningloader_to_disable_security_tools_and_deploy_gh0st_rat.txt",
       "Dragon Breath RONINGLOADER and Gh0st RAT (The Hacker News, Elastic)",
       "News article; trojanized NSIS, AV killing via driver/firewall/WDAC, injection, Gh0st capabilities. Unit 42 section (27-33) is review.",
       [
           ("T1036", [("employs trojanized NSIS installers masquerading as legitimate like Google Chrome and Microsoft Teams", 8)], "Masquerading installers."),
           ("T1027.009", [("act as a launchpad for two more embedded NSIS installers", 12)], "Embedded installers."),
           ("T1027.013", [("This involves delivering a DLL and an encrypted file", 13)], "Encrypted payload file."),
           ("T1620", [("with the former used to read the contents of the supposed PNG image and extract shellcode designed to launch another binary in memory", 13)],
            "In-memory loading."),
           ("T1562.001", [("attempting to remove any userland hooks by loading a fresh new", 14),
                          ("The malware then proceeds to terminate those identified processes.", 15),
                          ("to disable Microsoft Defender Antivirus", 24)], "Kills / blinds security tools."),
           ("T1518.001", [("scans a list of running processes for hard-coded antivirus-related solutions", 14)], "AV discovery."),
           ("T1562.004", [("Block all network communication by changing the firewall", 16),
                          ("create firewall rules to block inbound and outbound connections associated with Qihoo 360 security software", 23)], "Firewall changes."),
           ("T1055", [("Inject shellcode into the process (vssvc.exe)", 17),
                      ("Inject shellcode into the VSS service process using the technique called PoolParty", 19)], "Shellcode injection."),
           ("T1055.001", [("The end goal of the loader is to inject a rogue DLL into", 25)], "DLL injection into regsvr32."),
           ("T1543.003", [("creates a temporary service called", 22)], "Service to load the driver."),
           ("T1059.003", [("RONINGLOADER runs batch scripts to bypass User Account Control (UAC)", 23), ("run commands via", 26)], "Batch / cmd."),
           ("T1548.002", [("RONINGLOADER runs batch scripts to bypass User Account Control (UAC)", 23)], "UAC bypass."),
           ("T1112", [("configure Windows Registry keys", 26)], "Gh0st registry command."),
           ("T1070.001", [("clear Windows Event logs", 26)], "Gh0st log clearing."),
           ("T1105", [("download and execute files from provided URLs", 26)], "Gh0st download."),
           ("T1056.001", [("The variant also implements a module that captures keystrokes, clipboard contents, and foreground window titles.", 26)], "Keylogging."),
           ("T1115", [("The variant also implements a module that captures keystrokes, clipboard contents, and foreground window titles.", 26)], "Clipboard."),
           ("T1010", [("The variant also implements a module that captures keystrokes, clipboard contents, and foreground window titles.", 26)], "Window titles."),
       ],
       [
           ("T1204.002", [("employs trojanized NSIS installers masquerading as legitimate like Google Chrome and Microsoft Teams", 8)], "User launch implied."),
           ("T1036.008", [("the supposed PNG image", 13)], "Encrypted file with .png name."),
           ("T1057", [("scans a list of running processes for hard-coded antivirus-related solutions", 14)], "Covered by security software discovery."),
           ("T1134", [("granting itself the SeDebugPrivilege token", 17)], "Privilege adjustment."),
           ("T1583.001", [("mimicking i4tools, Youdao, and DeepSeek across over 2,000 domains", 29)], "Related Unit 42 campaign."),
           ("T1059.005", [("also runs an embedded Visual Basic Script that's responsible for decrypting and launching the final payload", 32)],
            "Related Unit 42 campaign."),
           ("T1574.001", [("by means of DLL side-loading", 32)], "Related Unit 42 campaign."),
       ])

# ---------------------------------------------------------------- S20 PhantomVAI Loader
report("S20", "r00389__phase_6__unknown__phantomvai_loader_delivers_a_range_of_infostealers.txt",
       "PhantomVAI Loader / Katz Stealer (Palo Alto Networks Unit 42)",
       "Phishing attachment, obfuscated JS/VBS, encoded PowerShell, steganography, VM checks, process hollowing.",
       [
           ("T1566.001", [("The infection chain starts with a phishing email that contains a malicious attachment.", 9)], "Phishing attachment."),
           ("T1204.002", [("to trick the targeted users into opening the malicious attachment", 10)], "User opens attachment."),
           ("T1059.007", [("The phishing email attachments are archived JavaScript or VBS files.", 11)], "JavaScript."),
           ("T1059.005", [("The phishing email attachments are archived JavaScript or VBS files.", 11)], "VBS."),
           ("T1027", [("Threat actors obfuscate these scripts in an attempt to bypass detections.", 11)], "Obfuscated scripts."),
           ("T1059.001", [("The script embeds a Base64-encoded PowerShell script and executes it", 12)], "PowerShell."),
           ("T1027.010", [("The script embeds a Base64-encoded PowerShell script and executes it", 12)], "Encoded command."),
           ("T1105", [("The decoded PowerShell script downloads and loads the next stage of the infection.", 13),
                      ("PhantomVAI Loader downloads the payload from the URL specified as a command-line parameter", 21)], "Downloads stages."),
           ("T1027.003", [("The PowerShell script downloads a GIF or other image file that conceals the loader payload.", 14)],
            "Steganography."),
           ("T1140", [("the PowerShell script decodes the text and loads the DLL", 16)], "Decodes the DLL."),
           ("T1497.001", [("it performs checks to determine whether it is running on a virtual machine", 19)], "VM checks."),
           ("T1055.012", [("using the process hollowing technique", 21)], "Process hollowing."),
           ("T1614.001", [("and compares it to a hardcoded list of country codes by using the following APIs:", 25)], "Language check."),
       ],
       [
           ("T1620", [("the PowerShell script decodes the text and loads the DLL", 16)], "Reflective load implied."),
           ("T1480", [("If it finds a match, Katz Stealer stops executing.", 26)], "CIS check as guardrail."),
       ])


def build() -> int:
    bundle = json.loads(ATTACK.read_text(encoding="utf-8"))
    attack = {}
    for o in bundle["objects"]:
        if o.get("type") == "attack-pattern":
            for ref in o.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    attack[ref["external_id"]] = o

    def name(tid):
        o = attack[tid]
        if "." in tid:
            return f"{attack[tid.split('.')[0]]['name']}: {o['name']}"
        return o["name"]

    def items(entries):
        return [{"technique_id": tid, "name": name(tid),
                 "evidence": [{"text": t, "source_lines": [ln]} for t, ln in spans], "reason": reason}
                for tid, spans, reason in entries]

    manifest_path = DATA / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["reports"] = [r for r in manifest["reports"] if not r["report_id"].startswith("S")]
    summary_path = DATA / "gt_summary_rag_candidate.csv"
    rows = [r for r in csv.DictReader(summary_path.open(encoding="utf-8-sig")) if not r["report_id"].startswith("S")]
    for rid in sorted(REPORTS):
        spec = REPORTS[rid]
        src = f"sample_loader/{spec['file']}"
        gt = {
            "report_id": rid, "source_file": src, "title": spec["title"], "attack_domain": "enterprise-attack",
            "role": "positive", "include_in_enterprise_recall": True, "audit_version": "v2-loader",
            "annotator": "Claude (draft, blind to pipeline ATT&CK output; to be reviewed by the author)",
            "audit_policy": {
                "strict_gt": "Report text itself must describe the defining ATT&CK behavior.",
                "review": "Plausible mapping but one defining condition is missing, uncertain, or only implied.",
                "chunk_policy": "Derive exact evidence chunks at evaluation time using the current rag.split_cti_chunks().",
            },
            "note": spec["note"], "strict_gt": items(spec["strict"]), "review": items(spec["review"]),
        }
        (HERE / f"{rid}.json").write_text(json.dumps(gt, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        manifest["reports"].append({"report_id": rid, "title": spec["title"], "source_file": src, "role": "positive",
                                    "strict_gt_count": len(spec["strict"]), "review_count": len(spec["review"]),
                                    "include_in_enterprise_recall": True})
        rows.append({"report_id": rid, "source_file": src[:-4], "strict_gt_count": str(len(spec["strict"])),
                     "review_count": str(len(spec["review"]))})
        print(f"{rid}: strict {len(spec['strict'])}, review {len(spec['review'])}")
    manifest["loader_extension"] = {
        "reports": sorted(REPORTS), "source": "data/sample_loader (from the 884-report Data_train/dataset/loader folder)",
        "strict_gt_total": sum(len(s["strict"]) for s in REPORTS.values()),
        "review_total": sum(len(s["review"]) for s in REPORTS.values()),
        "annotator": "Claude draft labels, blind to pipeline ATT&CK output; to be reviewed by the author",
    }
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with summary_path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["report_id", "source_file", "strict_gt_count", "review_count"])
        w.writeheader()
        w.writerows(rows)
    return 0


if __name__ == "__main__":
    raise SystemExit(build())
