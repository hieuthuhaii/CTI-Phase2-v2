#!/usr/bin/env python3
"""
loader_spec.py - ATT&CK ground truth for the 50 loader reports S01-S50 (data/sample_loader), GT v2 policy.

Labelled by Claude from the report text only, WITHOUT looking at the pipeline's ATT&CK output for these
reports (blind to predictions). To be reviewed by the author. Each entry: technique id, list of
(verbatim evidence span, 1-based source line), reason. Names are filled from ATT&CK 18.1 by build().

    python data/ground_truth/loader_spec.py      # writes S01.json ... S50.json, manifest + summary rows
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


# ---------------------------------------------------------------- third batch S21-S40 (added 2026-11-15)
# ---------------------------------------------------------------- S21 GHOSTPULSE
report("S21", "GHOSTPULSE_haunts_victims_using_defense_evasion_bag_o_tricks.txt",
       "GHOSTPULSE loader via signed MSIX packages (Elastic)",
       "Long technical analysis of a three-stage loader; delivery via MSIX, many evasion techniques.",
       [
           ("T1553.002", [("Elastic Security Labs has observed a campaign to compromise users with signed MSIX application packages to gain initial access.", 2)], "Signed MSIX packages."),
           ("T1204.002", [("we suspect the users are directed to download malicious MSIX packages", 4)], "User installs the MSIX package."),
           ("T1059.001", [("a PowerShell script is covertly used to download, decrypt, and execute GHOSTPULSE on the system.", 5)], "PowerShell stage 0."),
           ("T1105", [("the PowerShell script downloads a GPG-encrypted file from manojsinghnegi[.]com/2.tar.gpg", 7)], "Downloads the encrypted archive."),
           ("T1140", [("Next, the PowerShell script decrypts the file using the command-line GPG utility using the following parameters:", 9)], "GPG decryption."),
           ("T1036.003", [("which is in reality a renamed signed gup.exe", 25)], "Renamed legitimate updater binary."),
           ("T1574.001", [("The first stage of GHOSTPULSE is embedded within a malicious DLL that undergoes side-loading through a benign executable.", 31)], "DLL side-loading."),
           ("T1027.013", [("an encrypted file in one example handoff.wav", 26)], "Encrypted payload file."),
           ("T1027.007", [("utilizing the CRC32 algorithm as the API name hashing mechanism", 106)], "API hashing."),
           ("T1055", [("Shellcode (Stage 2) contained inside the decrypted and decompressed blob of data is written to the .text section of the freshly loaded DLL and then executed.", 104)], "Module stomping."),
           ("T1106", [("When the malware necessitates the execution of an NT API, it adds the API offset to the base address of ntdll.dll", 171)], "Direct NT API calls."),
           ("T1547.009", [("GHOSTPULSE has the ability to establish persistence, if configured to, by generating an .lnk", 188)], "Shortcut persistence."),
           ("T1055.013", [("GHOSTPULSE employs Process Doppelgänging, leveraging the NTFS transactions feature to inject the final payload into a new child process.", 212)], "Process Doppelganging."),
           ("T1102.001", [("In SectopRAT samples, the malware first reaches out to Pastebin to retrieve the command and control address.", 232)], "Pastebin dead drop resolver."),
       ],
       [
           ("T1036.005", [("The masquerading themes we’ve observed include installers for Chrome, Brave, Edge, Grammarly, and WebEx to highlight a few.", 4)], "Fake installers; naming not detailed."),
           ("T1583.008", [("compromised websites, search-engine optimization (SEO) techniques, or malvertising", 4)], "Suspected delivery vectors only."),
           ("T1027.015", [("At this stage, the data blob, which is already compressed, undergoes decompression by the malware.", 101)], "Compressed payload."),
           ("T1055.012", [("The malware then initiates a suspended child process using the executable specified in the Stage 2 configuration", 195)], "Suspended process overwritten; hollowing-like."),
           ("T1571", [("over TCP port 15647", 233)], "Payload C2 port."),
       ])

# ---------------------------------------------------------------- S22 Bumblebee
report("S22", "This_isnt_Optimus_Primes_Bumblebee_but_its_Still_Transforming.txt",
       "Bumblebee downloader (Proofpoint)",
       "Email campaigns with ISO/LNK and capability analysis of the loader.",
       [
           ("T1566.002", [("Once clicked, this would link the user to the download of a zipped ISO file, hosted on OneDrive.", 15)], "Link in email."),
           ("T1566.001", [("delivering emails that appeared to be replies to existing benign email conversations with malicious zipped ISO attachments", 29)], "Zipped ISO attachments."),
           ("T1204.002", [("The shortcut file, if ran, executed", 39)], "User runs the LNK."),
           ("T1218.011", [('rundll32.exe "C:\\Windows\\System32\\rundll32.exe"', 24)], "Rundll32 runs the DLL."),
           ("T1027.013", [("The zipped ISO was password-protected", 31)], "Password-protected archive."),
           ("T1480.002", [("a unique event is created that serves as a mutex to ensure only a single instance of the loader is running", 54)], "Single-instance mutex."),
           ("T1047", [("The following WMI queries are executed via a COM object to gather details needed for communication:", 56)], "WMI queries."),
           ("T1082", [("the malware begins gathering system information", 56)], "System information."),
           ("T1033", [("the loader creates the system version string which includes the caption of a WMI query, the host's username, and the domain of the host if applicable", 61)], "Username collection."),
           ("T1055.004", [("this loader utilizes an asynchronous procedure call (APC) injection to start the shellcode", 5)], "APC injection."),
           ("T1055.001", [("The Dij command adds the ability to inject DLLs into the memory of other processes.", 78)], "DLL injection."),
           ("T1105", [("Bumblebee's objective is to download and execute additional payloads.", 10)], "Downloads payloads."),
           ("T1140", [("It takes the base64 decoded content from the server response", 75)], "Base64 decoding."),
           ("T1559.001", [("writes it to disk at a hardcoded path and executes it via a COM object", 75)], "Execution through COM."),
           ("T1053.005", [("A scheduled task is created that invokes the Visual Basic Script via wscript.exe.", 71)], "Scheduled task persistence."),
           ("T1059.005", [("creating a Visual Basic Script that will load the DLL", 71)], "VBS loader script."),
           ("T1497.001", [("Specifically, the inclusion of anti-VM and anti-sandbox checks.", 92)], "Anti-VM checks."),
           ("T1057", [("checks current running processes against a hardcoded list of common tools used by malware analysts", 108)], "Process list check."),
           ("T1573.001", [("The developers added RC4 via a hardcoded key to the sample which is used to encrypt the requests and decrypt the responses.", 105)], "RC4-encrypted C2."),
       ],
       [
           ("T1036", [("The appearance of the opened HTML file masqueraded to look like an email containing a link to an unpaid invoice.", 17)], "HTML lure masquerading as email."),
           ("T1071.001", [("The loader checks into the C2 every 25 seconds to retrieve commands.", 62)], "Protocol implied by User-Agent only."),
           ("T1134", [("it prepares the process for injection by enabling debug privileges", 80)], "Debug privilege enabled."),
           ("T1027.007", [("via a dynamically resolved NtQueueApcThread", 88)], "Dynamic API resolution."),
           ("T1070.004", [("Sdl: uninstall loader", 68)], "Uninstall command; deletion not described."),
       ])

# ---------------------------------------------------------------- S23 Pikabot
report("S23", "Black Basta-Affiliated Water Curupira’s Pikabot Spam Campaign.txt",
       "Pikabot spam campaign by Water Curupira (Trend Micro)",
       "Thread-hijacking spam, JS/IMG/PDF chains, loader anti-analysis and core module discovery.",
       [
           ("T1566.001", [("through spam emails containing an archive or a PDF attachment", 7)], "Malicious attachments."),
           ("T1027.013", [("This attachment is either a password-protected archive ZIP file containing an IMG file or a PDF file.", 10)], "Password-protected archive."),
           ("T1204.002", [("Once executed by the victim, the script will attempt to execute a series of commands using conditional execution.", 13)], "Victim runs the script."),
           ("T1027", [("The attached archive contains a heavily obfuscated JavaScript (JS) with a file size amounting to more than 100 KB.", 13)], "Obfuscated JS."),
           ("T1059.007", [("The JavaScript will run multiple commands in an attempt to retrieve the malicious payload from different external websites using Curl.exe", 25)], "JavaScript downloader."),
           ("T1059.003", [("The script attempts command execution using cmd.exe.", 14)], "cmd.exe."),
           ("T1105", [("the script employs Curl.exe to download the Pikabot payload from an external server", 14)], "Curl download."),
           ("T1218.011", [("it uses rundll32.exe to execute the downloaded Pikabot payload", 15)], "Rundll32."),
           ("T1036", [("an LNK file posing as a Word document", 17)], "LNK disguised as document."),
           ("T1622", [("a shellcode that identifies if the process is being debugged by calling the Windows API NtQueryInformationProcess twice", 28)], "Debugger check."),
           ("T1497.001", [("The DLL files loaded to detect sandboxes", 41)], "Sandbox DLL check."),
           ("T1027.003", [("the malware loads a set of PNG images from its resources section which contains an encrypted chunk of the core module", 42)], "Payload hidden in PNG images."),
           ("T1140", [("Once the core payload has been decrypted", 42)], "Decrypts the core module."),
           ("T1055", [("the Pikabot injector creates a suspended process (%System%\\SearchProtocolHost) and injects the core module into it", 42)], "Injection into SearchProtocolHost."),
           ("T1106", [("The injector uses indirect system calls to hide its injection.", 42)], "Indirect syscalls."),
           ("T1027.007", [("Using a hash of each API", 43)], "API hashing."),
           ("T1614.001", [("and stops its execution if the language is any of the following", 44)], "Language check."),
           ("T1480.002", [("ensure that only one instance of itself is running by creating a hard-coded mutex", 47)], "Mutex."),
           ("T1082", [("involves obtaining details about the victim", 48)], "System details."),
           ("T1033", [("whoami.exe /all", 51)], "whoami."),
           ("T1016", [("ipconfig.exe /all", 52)], "ipconfig."),
           ("T1049", [("netstat.exe -aon", 53)], "netstat."),
           ("T1057", [("A list of running processes on the system will also be gathered", 55)], "Process listing."),
           ("T1041", [("Once all the information is gathered, it will be sent to one of the following IP addresses", 56)], "Sends data to C2."),
       ],
       [
           ("T1585.002", [("Malicious actors send these emails using addresses (created either through new domains or free email services)", 9)], "Sender accounts created; not detailed."),
           ("T1571", [("70[.]34[.]209[.]101:13720", 57)], "Non-standard C2 ports."),
           ("T1055.012", [("the Pikabot injector creates a suspended process", 42)], "Suspended-process injection; hollowing not stated."),
       ])

# ---------------------------------------------------------------- S24 DarkGate
report("S24", "DarkGate Opens Organizations for Attack via Skype, Teams.txt",
       "DarkGate via Skype and Teams messages (Trend Micro)",
       "IM-delivered VBS/LNK leading to AutoIt-based DarkGate; capability list at the start.",
       [
           ("T1566.003", [("abusing instant messaging platforms to deliver a VBA loader script to victims", 4)], "Phishing via Skype/Teams."),
           ("T1586", [("The victims received a message from a compromised Skype account", 20)], "Compromised account used to send."),
           ("T1199", [("the threat actor abused a trusted relationship between the two organizations to deceive the recipient", 19)], "Trusted supplier relationship."),
           ("T1204.002", [("The VBA script, once executed by the victim", 21)], "Victim runs the script."),
           ("T1036.007", [("The spacing in the file name tricks the user into believing the file is a .PDF document while hiding the real format as www.skype[.]vbs.", 20),
                          ("The .ZIP file contains the following .LNK files posing as a PDF document:", 27)], "Double extension."),
           ("T1059.005", [("detected the loading of the VBA script via its execution using the Windows native wscript.exe", 22)], "VBScript via wscript."),
           ("T1059.003", [("Curl was executed via cmd.exe with the following parameters", 23)], "cmd.exe."),
           ("T1105", [("The script then downloads the AutoIt3 executable and .AU3 script from an external server hosting the files.", 21)], "Downloads AutoIt and script."),
           ("T1036.003", [("copies the legitimate curl.exe with same name of the directory created", 21)], "Renamed curl.exe."),
           ("T1059.010", [("DarkGate also uses a Windows-specific automation and scripting tool called AutoIt to deliver and execute its malicious capabilities.", 16)], "AutoIt."),
           ("T1027.010", [("the addition of obfuscation to its command lines", 17)], "Command obfuscation."),
           ("T1204.001", [("The victim is lured to navigate the SharePoint site given and download the file", 26)], "SharePoint link."),
           ("T1140", [("to decrypt and execute the DarkGate payload", 40)], "Decrypts the payload."),
           ("T1055", [("These are injected with shellcode to execute the DarkGate payload in memory.", 41)], "Shellcode injection."),
           ("T1547.001", [("The malware achieves persistence by dropping a randomly named LNK file to the Windows User Startup folder", 42)], "Startup folder."),
           ("T1036.005", [("which helps in its attempt to masquerade itself", 50)], "Intel/Adobe folders."),
       ],
       [
           ("T1497.001", [("The AU3 file first performs the following checks before loading the script.", 37)], "Environment checks."),
           ("T1056.001", [("Perform keylogging", 13)], "Capability list."),
           ("T1555.003", [("Steal information from browsers", 14)], "Capability list."),
           ("T1219", [("Implement remote access software (such as remote desktop protocol or RDP, hidden virtual network computing or hVNC, and AnyDesk)", 11)], "Capability list."),
           ("T1496", [("Enable cryptocurrency mining functionality (start, stop, and configure)", 12)], "Capability list."),
       ])

# ---------------------------------------------------------------- S25 DTPacker
report("S25", "DTPacker__a_.NET_Packer_with_a_Curious_Password.txt",
       "DTPacker .NET packer and downloader (Proofpoint)",
       "Mostly decoding details of the packer stages.",
       [
           ("T1566.001", [("The attachment is typically a malicious document or compressed executable", 11)], "Email attachments."),
           ("T1204.002", [("when interacted with by a user, downloads the packer executable", 11)], "User opens attachment."),
           ("T1105", [("The download decodes to the usual second stage which in turn decodes to Agent Tesla.", 49)], "Downloader variant."),
           ("T1027.002", [("we describe a two-stage commodity .NET packer or downloader", 8)], "Packer."),
           ("T1140", [("Earlier versions of DTPacker used a custom XOR routine to decode the malicious content in both stages.", 14)], "XOR decoding."),
           ("T1027.013", [("The intermediate stage is stored in a .NET resource encoded with the custom XOR routine and key", 19)], "Encoded resource."),
           ("T1027", [("the Download URLs are stored as strings obfuscated with junk Unicode characters", 29)], "String obfuscation."),
       ],
       [
           ("T1036", [("The sites masqueraded as legitimate Liverpool FC and fan-related websites.", 71)], "Decoy download sites."),
           ("T1497", [("The malware uses multiple obfuscation techniques to evade antivirus, sandboxing, and analysis.", 9)], "Sandbox evasion not detailed."),
           ("T1620", [("The malware decodes an embedded or downloaded resource to a DLL which contains the malware payload, and then executes the malware.", 11)], "In-memory load implied."),
           ("T1588.001", [("It is likely distributed on underground forums.", 9)], "Obtained malware; speculative."),
       ])

# ---------------------------------------------------------------- S26 CyaX / Hectobmp packers
report("S26", "Commodity_.NET_Packers_use_Embedded_Images_to_Hide_Payloads.txt",
       "CyaX and Hectobmp .NET packers hiding payloads in images (Proofpoint)",
       "Packer internals only; no delivery chain.",
       [
           ("T1027.003", [("We discuss two prevalent such packers used to distribute a wide variety of malware but hiding the intended payload in images.", 3)], "Payload in images."),
           ("T1027.002", [("Sometimes the intermediate executable uses an additional commodity packer such as ConfuserEx or .NET Reactor.", 13)], "Packing."),
           ("T1027.009", [("the .NET executable contains a square PNG image in a .NET resource", 12)], "Embedded payload."),
           ("T1140", [("The image can be decoded to an intermediate executable, which contains a .NET resource which in turn can be decoded to the payload.", 13)], "Decoding stages."),
       ],
       [
           ("T1027.015", [("the payload is compressed using zlib Deflate", 63)], "Compression."),
           ("T1497", [("Most malware is distributed in \"packed\" form: typically an executable containing code to evade antivirus detection and sandboxes before extracting and executing the intended payload.", 1)], "Generic statement."),
       ])

# ---------------------------------------------------------------- S27 HCrypt
report("S27", "Water Basilisk Uses New HCrypt Variant to Flood Victims with RAT Payloads.txt",
       "Water Basilisk HCrypt campaign (Trend Micro)",
       "ISO/VBS/PowerShell fileless chain loading multiple RATs.",
       [
           ("T1566", [("A phishing email or website tricks a user into downloading and executing the malicious ISO file that contains the initial VBScript stager", 15)], "Phishing email or site."),
           ("T1204.002", [("tricks a user into downloading and executing the malicious ISO file", 15)], "User opens ISO."),
           ("T1059.005", [("This file contains an obfuscated VBScript stager responsible for downloading and executing the next stage", 8)], "VBScript."),
           ("T1059.001", [("The final stage is an obfuscated PowerShell script that contains the payloads", 9)], "PowerShell."),
           ("T1027", [("This new variant uses a newer obfuscation mechanism compared to what has been observed in past reports.", 4)], "Obfuscation."),
           ("T1105", [("The initial VBScript downloads and executes the next stage VBScript content via a PowerShell command in memory", 16)], "Downloads next stage."),
           ("T1608.001", [("the attacker mostly used publicly available file hosting services such as", 7)], "Malware hosted on file sharing."),
           ("T1584.004", [("hacked WordPress websites were used to host phishing kits", 7)], "Compromised web servers."),
           ("T1547.001", [("adding it to the Startup path", 24)], "Startup persistence."),
           ("T1055", [("responsible for deobfuscating, loading, and injecting payload(s) into the given hardcoded legitimate process", 26)], "Injection into legitimate process."),
           ("T1620", [("which reflectively loads a .NET PE payload in a selected .NET legitimate process", 27)], "Reflective load."),
           ("T1140", [("The final stage PowerShell is responsible for deobfuscating and injecting the payload", 18)], "Deobfuscation."),
           ("T1115", [("clipboard content for Bitcoin and Ethereum addresses using regex", 30)], "Clipboard monitoring."),
       ],
       [
           ("T1565", [("then replaces them with the attacker", 30)], "Clipboard address replacement."),
           ("T1588.001", [("It is identified as a crypter-as-a-service, paid for by threat actors to load a RAT", 5)], "Purchased crypter."),
       ])

# ---------------------------------------------------------------- S28 SeroXen
report("S28", "SeroXen Incorporates Latest BatCloak Engine Iteration.txt",
       "SeroXen with BatCloak batch obfuscation (Trend Micro)",
       "Obfuscated batch loader, PowerShell decryption and reflective load; builder analysis.",
       [
           ("T1204.002", [("the targeted user is lured into executing a batch file", 9)], "User runs batch file."),
           ("T1059.003", [("The batch file's role is to deobfuscate the PowerShell script and execute it.", 54)], "Batch."),
           ("T1027.010", [("Utilization of sophisticated string manipulation techniques to obfuscate the initial", 16)], "Command obfuscation."),
           ("T1027.016", [("the incorporation of superfluous code fragments or", 21)], "Junk code."),
           ("T1036.003", [("Copy the PowerShell executable from System32 to the current directory", 25),
                          ("Name this copied PowerShell after the batch filename with an appended .exe", 27)], "Renamed PowerShell copy."),
           ("T1059.001", [("Use the PowerShell command to decrypt and execute the encrypted payload", 28)], "PowerShell."),
           ("T1140", [("The deobfuscated sequence of PowerShell commands decrypt the payload and employ an assembly reflection mechanism to reflectively load it.", 36)], "Decryption."),
           ("T1620", [("The deobfuscated sequence of PowerShell commands decrypt the payload and employ an assembly reflection mechanism to reflectively load it.", 36)], "Reflective load."),
           ("T1027.013", [("Next, the builder compresses the C# loader, encrypts it using AES/XOR (depending on the configuration), and encodes it in Base64.", 53)], "Encrypted payload."),
           ("T1027.009", [("Finally, it creates a batch file and includes the encoded C# loader binary into it.", 53)], "Embedded payload."),
           ("T1562.001", [("This technique is used to attempt evading user-land monitoring done by antivirus technologies and/or endpoint detection and response (EDR) solutions", 51)], "API unhooking."),
           ("T1608.001", [("these malicious archives are hosted on the Discord CDN", 10)], "Discord CDN hosting."),
       ],
       [
           ("T1036", [("The figure sample exhibits an obfuscated SeroXen batch payload camouflaged under the guise of a Fortnite hack.", 13)], "Game cheat lure."),
           ("T1014", [("SeroXen is a modified version of Quasar RAT with a rootkit and other modifications", 45)], "Rootkit not described."),
       ])

# ---------------------------------------------------------------- S29 Netwalker
report("S29", "Reflective Loading Runs Netwalker Fileless Ransomware.txt",
       "Netwalker via reflective DLL loading in PowerShell (Trend Micro)",
       "PowerShell loader and ransomware behaviour.",
       [
           ("T1059.001", [("written in PowerShell and executed directly in memory", 4)], "PowerShell."),
           ("T1620", [("This type of threat leverages a technique called reflective dynamic-link library (DLL) injection, also referred to as reflective DLL loading.", 5)], "Reflective loading."),
           ("T1055.001", [("The file reflectively injects a ransomware DLL into the memory of the legitimate running process explorer.exe.", 14)], "DLL injection into explorer."),
           ("T1027", [("The script hides under multiple layers of encryption, obfuscation, and encoding techniques.", 8)], "Layered obfuscation."),
           ("T1140", [("The top-most layer executes a base64-encoded command.", 8)], "Decoding layers."),
           ("T1027.009", [("The ransomware is embedded in the script in hex format.", 14)], "Embedded payload."),
           ("T1082", [("determine the environment it is running on", 17)], "Architecture check."),
           ("T1057", [("in this case it searches for the running Windows Explorer process", 25)], "Process search."),
           ("T1490", [("Finally, it deletes Shadow Volume Copies", 29)], "Shadow copies."),
           ("T1486", [("after it has encrypted the data and documents of the victim", 35)], "Encryption."),
           ("T1112", [("It adds the following registry entry.", 37)], "Registry entry."),
           ("T1489", [("The ransomware terminates some processes and services", 41)], "Stops services."),
           ("T1562.001", [("The ransomware also stops security software-related processes to evade detection", 50)], "Stops security software."),
       ],
       [
           ("T1106", [("To successfully perform reflective injection, it first locates the API addresses of the functions it needs from kernell32.dll:", 19)], "API resolution."),
           ("T1083", [("Netwalker mainly targets common user files during its encryption routine", 60)], "File targeting."),
       ])

# ---------------------------------------------------------------- S30 Trickbot JS
report("S30", "Trickbot Delivered via Highly Obfuscated JS File.txt",
       "Trickbot via obfuscated JS dropped from Word document (Trend Micro)",
       "Spam document, JS downloader with sandbox checks, Trickbot capabilities.",
       [
           ("T1566.001", [("from distributed spam emails that contain a Microsoft Word document with enabled macro", 4)], "Malicious attachment."),
           ("T1204.002", [("Once the document is clicked, it drops a heavily obfuscated JS file (JavaScript) that downloads Trickbot as its payload.", 4)], "User opens document."),
           ("T1027", [("The script is obfuscated and contains different functions.", 10)], "Obfuscated JS."),
           ("T1059.007", [("the JS file is already running in the background", 12)], "JavaScript."),
           ("T1547.001", [("For persistence, the malware creates a copy of itself into the Startup folder as Shell.jse.", 14)], "Startup folder."),
           ("T1057", [("The JS file also checks for running processes", 14)], "Process check."),
           ("T1497.001", [("the malware assumes it to be an indicator that it is running in a virtual or sandbox environment", 15)], "Sandbox check."),
           ("T1033", [("the malware inspects if the environment it runs in relates to specific usernames", 15)], "Username check."),
           ("T1105", [("then checks for the file to be downloaded", 54)], "Downloads payload."),
           ("T1140", [("The .cro file will then be decoded using certutil.exe", 54)], "Certutil decoding."),
           ("T1082", [("Aside from stealing system information such as OS, CPU, and memory information", 56)], "System info."),
           ("T1087", [("user accounts", 56)], "Accounts."),
           ("T1518", [("installed programs and services", 56)], "Installed software."),
           ("T1016", [("IP configuration; and network information (configuration, users, and domain settings)", 56)], "Network configuration."),
           ("T1555.003", [("Browser credentials and information (Google Chrome, Internet Explorer, Microsoft Edge, and Mozilla Firefox)", 64)], "Browser credentials."),
           ("T1018", [("The module uses LDAP queries to search for PoS information on machines with the following substrings:", 72)], "LDAP machine search."),
           ("T1083", [("it will search for files with the following extensions in the removable and network drives", 84)], "File search."),
           ("T1091", [("The said files will all then be deleted and replaced with a copy of the malware", 96)], "Copies itself to removable drives."),
       ],
       [
           ("T1027.009", [("It does this by disguising the script through the same font color as the document background.", 8)], "Script hidden in document."),
           ("T1539", [("Internet cookies", 70)], "Cookie theft."),
           ("T1185", [("a proxy module that intercepts and modifies web traffic on an affected device", 83)], "Web traffic manipulation."),
           ("T1080", [("in the removable and network drives", 84)], "Network drive files replaced."),
           ("T1007", [("installed programs and services", 56)], "Services listed with programs."),
       ])

# ---------------------------------------------------------------- S31 LokiBot via MSI
report("S31", "Attack Using Windows Installer Leads to LokiBot.txt",
       "CVE-2017-11882 document leading to MSI-installed LokiBot (Trend Micro)",
       "Short report; exploit, msiexec download, hollowing.",
       [
           ("T1566.001", [("The email also contains an attached document file labeled", 6)], "Attachment."),
           ("T1203", [("However, the attachment is actually used to exploit CVE-2017-11882.", 6)], "Office exploit."),
           ("T1218.007", [("leads to the download and installation of a malicious MSI package labeled zus.msi via Windows Installer", 9)], "msiexec."),
           ("T1105", [("leads to the download and installation of a malicious MSI package labeled zus.msi", 9)], "Downloads MSI."),
           ("T1059.003", [("Call cmd.exe /c msiexec /q /I", 10)], "cmd.exe."),
           ("T1027", [("it may contain either a heavily obfuscated Microsoft Intermediate Language (MSIL) or Delphi binary file", 13)], "Obfuscated binary."),
           ("T1055.012", [("This instance will be hollowed out and replaced with the malware payload.", 15)], "Process hollowing."),
       ],
       [
           ("T1027.015", [("it provides a compression layer that file scan engines need to process and enumerate", 14)], "Compression layer."),
       ])

# ---------------------------------------------------------------- S32 Powload
report("S32", "Examining Powload’s Evolution.txt",
       "Powload macro downloader with steganography (Trend Micro)",
       "Short report on spam macros, image steganography and region checks.",
       [
           ("T1566.001", [("The attachments in the spam emails have malicious macro code embedded inside the document", 10)], "Attachments."),
           ("T1059.005", [("have malicious macro code embedded inside the document that executes a PowerShell script", 10)], "VBA macro."),
           ("T1059.001", [("executes a PowerShell script, which downloads an image hosted online", 10)], "PowerShell."),
           ("T1105", [("which downloads an image hosted online", 10)], "Downloads image."),
           ("T1027.003", [("it uses steganography to retrieve an image containing malicious code", 9)], "Steganography."),
           ("T1204.002", [("to urge users to download and click the attachments", 13)], "User opens attachment."),
           ("T1614", [("Others get the value of the xlCountrySetting property", 17),
                      ("determine the location by accessing a URL", 17)], "Location discovery."),
           ("T1480", [("will only execute its main routine if the xlCountrySetting is equal to 81 (Japan) or 82 (Korea)", 19)], "Execution guardrail."),
       ],
       [
           ("T1586.002", [("hijacking email accounts", 2)], "Mentioned only in overview."),
       ])

# ---------------------------------------------------------------- S33 bitmap resources
report("S33", "r00315__phase_2__unknown__stealthy_net_malware_hiding_malicious_payloads_as_bitmap_resources.txt",
       ".NET malware hiding payloads in bitmap resources (Unit 42)",
       "Malspam with multi-stage .NET loaders; mostly unpacking analysis.",
       [
           ("T1566.001", [("We observed multiple waves of malspam from a campaign using email attachments", 4)], "Attachments."),
           ("T1027.003", [("The use of bitmap resources to conceal malicious payloads is a steganography technique that is prevalent in malspam campaigns.", 25)], "Steganography."),
           ("T1027.009", [("using bitmap resources embedded in otherwise benign 32-bit .NET applications", 6)], "Embedded payloads."),
           ("T1140", [("Montero.dll accomplishes the deobfuscation by applying XOR encryption with subtraction", 19)], "Deobfuscation."),
           ("T1620", [("TL.dll deobfuscates and loads the bitmap resource named rbzR as Montero.dll", 18)], "In-memory assembly load."),
       ],
       [
           ("T1036", [("uses a copy of a legitimate .exe file for an application named Windows Forms OCR", 6)], "Trojanized legitimate application."),
           ("T1048.003", [("Post-infection SMTP data exfiltration", 32)], "Heading only."),
       ])

# ---------------------------------------------------------------- S34 Nerbian RAT
report("S34", "Nerbian_RAT_Using_COVID-19_Themes_Features_Sophisticated_Evasion_Techniques.txt",
       "Nerbian RAT and dropper (Proofpoint)",
       "WHO-themed macro document, Go dropper with anti-analysis, RAT C2.",
       [
           ("T1566.001", [("include an attached Word document containing macros", 13)], "Attachment."),
           ("T1656", [("The emails claimed to be representing the World Health Organization (WHO) with important information regarding COVID-19.", 9)], "WHO impersonation."),
           ("T1204.002", [("When users enable macros on this document, the document executes an embedded macro that drops a .bat file", 21)], "User enables macros."),
           ("T1059.005", [("the document executes an embedded macro that drops a .bat file", 21)], "Macro."),
           ("T1059.003", [("This batch file performs a PowerShell Invoke Web Request (IWR) to the URL:", 23)], "Batch."),
           ("T1059.001", [("This batch file performs a PowerShell Invoke Web Request (IWR) to the URL:", 23)], "PowerShell IWR."),
           ("T1105", [("It renames the downloaded file to UpdateUAV.exe, and drops it into:", 25)], "Downloads dropper."),
           ("T1027.002", [("It is a 64-bit executable, written in Golang, 3.5MB in size, and UPX packed.", 28)], "UPX."),
           ("T1497.001", [("The dropper will stop execution if it encounters any of the following conditions:", 49)], "Anti-VM conditions."),
           ("T1082", [("The size of the hard disk on the system is less than a certain size.", 50)], "Disk size."),
           ("T1047", [("The name of the hard disk, according to WMI contains one of the following strings:", 51)], "WMI query."),
           ("T1016", [("The MAC address queried returns any of the following OUI values:", 55)], "MAC address."),
           ("T1057", [("Any of the following reverse engineering/debugging programs are encountered in the process list:", 57)], "Process list."),
           ("T1622", [("Uses the IsDebuggerPresent API to determine if the executable is being debugged", 63)], "Debugger check."),
           ("T1053.005", [("the dropper will attempt to establish a scheduled task named MicrosoftMouseCoreWork to start the RAT payload hourly to establish persistence", 73)], "Scheduled task."),
           ("T1071.001", [("Additional communication observed was a POST request to the configured C2 domains and IP addresses", 126)], "HTTP POST C2."),
           ("T1132.001", [("All of this data is both base64 encoded and encrypted", 127)], "Base64 encoding."),
           ("T1573.001", [("the next 24 bytes contain an AES key that can be used to decrypt the remaining data", 134)], "AES-encrypted C2 data."),
           ("T1041", [("exfiltrated data from the victim host", 133)], "Exfiltration over C2."),
       ],
       [
           ("T1497.003", [("If the time threshold is reached, the malware assumes it is being debugged, and will exit.", 61)], "Timing check."),
           ("T1036.005", [("C:\\ProgramData\\USOShared\\MoUsoCore.exe", 72)], "Name mimics Windows update component."),
           ("T1056.001", [("The RAT appears to have the ability to log keystrokes", 112)], "Hedged."),
           ("T1113", [("This repo is a Go library for performing screen captures on a variety of different operating systems.", 122)], "Inferred from library."),
           ("T1027.013", [("most of which are dictated by encrypted configuration settings in the binary itself", 78)], "Encrypted config."),
       ])

# ---------------------------------------------------------------- S35 PureRAT Foxit
report("S35", "PureRAT Campaign Targets Job Seekers, Abuses Foxit PDF Reader for DLL Side-loading.txt",
       "PureRAT via Foxit PDF Reader DLL side-loading (Trend Micro)",
       "Job-themed archives, side-loading, Python shellcode loader.",
       [
           ("T1566.001", [("Archive files, with filenames such as Overview_of_Work_Expectations.zip", 14)], "Email archives."),
           ("T1204.002", [("The screenshot below shows what the users see after clicking the malicious file from the archive.", 18)], "User runs file."),
           ("T1036.003", [("The archive file from the email lure contains a renamed version of FoxitPDFReader.exe", 16),
                          ("The python.exe was renamed as", 28)], "Renamed legitimate binaries."),
           ("T1574.001", [("performing dynamic-link library (DLL) side-loading to gain a foothold in the system", 5)], "DLL side-loading."),
           ("T1564.001", [("the archive file contains a malicious hidden msimg32.dll", 22)], "Hidden files."),
           ("T1036.008", [("The document.docx file is actually a disguised 7zip executable", 24)], "Wrong file type."),
           ("T1059.003", [("Following extraction, the batch file invokes the Python interpreter to execute the malicious Python script", 26)], "Batch."),
           ("T1059.006", [("Following extraction, the batch file invokes the Python interpreter to execute the malicious Python script", 26)], "Python."),
           ("T1105", [("an encoded base64 is downloaded from 196[.]251[.]86[.]145", 27)], "Download."),
           ("T1547.001", [("It also creates an autorun registry entry to make it persistent in the system.", 28)], "Run key."),
           ("T1620", [("stitched together by DLL side-loading, script executions, and .NET reflection loading", 21)], "Reflective .NET load."),
       ],
       [
           ("T1036", [("This executable also uses the Foxit logo as its icon to look more convincing.", 16)], "Icon masquerading."),
           ("T1140", [("an encoded base64 is downloaded from", 27)], "Decoding implied."),
           ("T1555.003", [("The attack steals data from the user’s internet browsers.", 29)], "Browser data; type unclear."),
           ("T1573.002", [("certificates used by PureRAT SSL as part of its secure communication", 31)], "TLS C2."),
           ("T1027", [("obfuscation through deeply nested directory paths", 11)], "Nested paths."),
       ])

# ---------------------------------------------------------------- S36 SocGholish / BLISTER
report("S36", "Thwarting Loaders From SocGholish to BLISTER’s LockBit Payload.txt",
       "SocGholish and BLISTER leading to Cobalt Strike and LockBit (Trend Micro MDR)",
       "Drive-by fake update, discovery commands, BLISTER evasion, post-exploitation.",
       [
           ("T1189", [("the user had unknowingly accessed a compromised legitimate website, which prompted a drive-by download of a malicious file into their system", 9)], "Drive-by."),
           ("T1036.005", [("which masquerades as an update for the browser", 10)], "Fake browser update."),
           ("T1027", [("The contained script here is obfuscated.", 10)], "Obfuscated JS."),
           ("T1204.002", [("Thankfully, user execution is still required for this threat to proceed.", 10)], "User execution."),
           ("T1059.007", [("The malware then drops an additional .js file that executes a few other discovery commands.", 20)], "JavaScript."),
           ("T1059.003", [('cmd.exe" /C whoami /all', 19)], "cmd.exe."),
           ("T1069.002", [('net group "domain admins" /domain', 13)], "Domain groups."),
           ("T1087.002", [("net user victim /domain", 15)], "Domain account."),
           ("T1482", [("nltest /domain_trusts", 16)], "Domain trusts."),
           ("T1018", [("nltest /dclist:", 18)], "Domain controllers."),
           ("T1033", [("whoami /all", 19)], "whoami."),
           ("T1105", [("Finally, it downloads and executes the Cobalt Strike beacon", 20)], "Downloads beacon."),
           ("T1497.003", [("will create a thread that will essentially put itself to sleep for 10 minutes before decrypting and executing its shell code", 33)], "Sleep delay."),
           ("T1140", [("It then proceeds to decrypt, load, and execute the shell code", 37)], "Decrypts shellcode."),
           ("T1036.003", [("renaming legitimate DLLs like Rundll32.exe to stay under the radar", 54)], "Renamed rundll32."),
           ("T1218.011", [("which is the copy of the file (Rundll32.exe in this case ) that executes the sample wimgapi.dll", 36)], "Rundll32 proxy."),
           ("T1547.001", [(r"%User Startup%\\TermSvc.lnk, which executes the aforementioned dropped copy", 36)], "Startup folder."),
           ("T1106", [("It utilizes VirtualAlloc, VirtualProtect, and CreateThread to decrypt the shell code and execute in memory.", 37),
                      ("Use of direct system calls to avoid hooks of the antivirus Userland", 52)], "Native API / syscalls."),
           ("T1087", [("Account discovery", 40)], "Account discovery."),
           ("T1550.002", [("Pass-the-hash for privilege escalation", 41)], "Pass the hash."),
           ("T1040", [("Network sniffing of port 135", 42)], "Sniffing."),
           ("T1555.003", [("Copying of browser login data", 43)], "Browser login data."),
           ("T1570", [("Lateral movement via dropping Cobalt Strike copies into remote machines", 44)], "Lateral tool transfer."),
           ("T1553.002", [("Use of valid code signing certificates to persist in the system", 51)], "Code signing."),
           ("T1055", [("Injection of the payload into a legitimate process such as werfault.exe", 54)], "Injection."),
           ("T1027.009", [("It can also have an embedded Cobalt Strike or BitRat payload in its resource section.", 48)], "Embedded payload."),
           ("T1562.001", [("the threat actors dropped and executed batch scripts to stop antivirus agents (KillAV)", 59)], "KillAV."),
           ("T1489", [("and critical services (SQL, Veeam, Exchange, and others)", 59)], "Stops services."),
           ("T1484.001", [("The script will also update the Group Policy Object (GPO) in the machine", 59)], "GPO change."),
           ("T1053.005", [("creates scheduled task", 59)], "Scheduled task."),
           ("T1070.001", [("finally clear the Windows Events logs", 59)], "Clears event logs."),
       ],
       [
           ("T1555.004", [("cmdkey /list", 14)], "Lists stored credentials."),
           ("T1027.007", [("We also observed the harvesting of API functions, which are called only when needed", 38)], "API harvesting."),
           ("T1036", [("the Cobalt Strike file was a tampered version of a legitimate DLL where an export function was modified to contain the Cobalt Strike", 32)], "Tampered legitimate DLL."),
           ("T1486", [("the LockBit sample would ultimately be executed", 60)], "Encryption prevented."),
       ])

# ---------------------------------------------------------------- S37 Sosano polyglot
report("S37", "Call_It_What_You_Want_Threat_Actor_Delivers_Highly_Targeted_Multistage_Polyglot_Malware.txt",
       "UNK_CraftyCamel polyglot files delivering Sosano (Proofpoint)",
       "Compromised supplier email, polyglot PDF/HTA/ZIP chain, Go backdoor.",
       [
           ("T1586.002", [("leveraged access to a compromised email account belonging to the Indian electronics company INDIC Electronics to send malicious email messages", 11)], "Compromised email account."),
           ("T1566.002", [("The emails contained URLs pointing to the actor-controlled domain indicelectronics[.]net", 11)], "Links in email."),
           ("T1583.001", [("which mimics the legitimate INDIC electronics domain", 11)], "Lookalike domain."),
           ("T1036.007", [("the XLS file was actually an LNK file using a double extension", 15)], "Double extension."),
           ("T1027.009", [("the first, a PDF file appended with an HTA while the second PDF file had a ZIP archive appended", 15)], "Polyglot embedded payloads."),
           ("T1059.003", [("The LNK file launches cmd[.]exe", 21)], "cmd.exe."),
           ("T1218.005", [("uses mshta[.]exe to execute the PDF/HTA polyglot file", 21)], "Mshta."),
           ("T1547.001", [("The HTA then writes the URL file to the registry for persistence", 23)], "Registry persistence."),
           ("T1140", [("Once found, the JPG gets XORed with the string", 23)], "XOR decoding."),
           ("T1027", [("with additional, unnecessary Golang libraries to obfuscate and complicate analysis", 27)], "Bloated binary."),
           ("T1497.003", [("This sleep routine helps the malware evade detection in automated analysis sandboxes and endpoint defenses.", 28)], "Random sleep."),
           ("T1071.001", [("the malware waits for further commands by periodically sending an HTTP GET request to the C2 server", 29)], "HTTP C2."),
           ("T1105", [("The Sosano backdoor can download and execute a next stage payload", 31)], "Next stage."),
       ],
       [
           ("T1199", [("The malicious messages were sent from a compromised entity in a trusted business relationship with the targets", 3)], "Trusted partner used for phishing."),
           ("T1036.008", [("The executable looks for a file called", 23)], "DLL stored as JPG."),
           ("T1204.002", [("which downloaded a ZIP archive that, at first glance, contained an XLS file and two PDF files", 12)], "User action implied."),
       ])

# ---------------------------------------------------------------- S38 TryCloudflare RATs
report("S38", "Threat_Actor_Abuses_Cloudflare_Tunnels_to_Deliver_RATs.txt",
       "RAT delivery via TryCloudflare tunnels (Proofpoint)",
       "Email to .URL/LNK/BAT/Python chain; two campaign examples.",
       [
           ("T1566.002", [("tax-themed messages contained URLs leading to a zipped .URL file", 19)], "Links."),
           ("T1566.001", [("messages contained HTML attachments with a search-ms query which pointed to a LNK file", 26)], "HTML attachments."),
           ("T1204.001", [("clicking on the malicious link", 33)], "User clicks link."),
           ("T1204.002", [("double clicking on multiple files such as the LNK or VBS files", 33)], "User runs files."),
           ("T1105", [("When executed, it establishes a connection to an external file share, typically via WebDAV, to download an LNK or VBS file.", 9)], "WebDAV download."),
           ("T1059.003", [("the LNK/VBS executes a BAT or CMD file that downloads a Python installer package and a series of Python scripts leading to malware installation", 9)], "BAT/CMD."),
           ("T1059.006", [("each unique Python script leading to the installation of a different malware", 10)], "Python scripts."),
           ("T1059.001", [("it led to a CMD helper script which called PowerShell to download a zipped Python package and Python scripts", 21)], "PowerShell."),
           ("T1027", [("this changed in June when the threat actors began to incorporate obfuscation in their code", 13)], "Script obfuscation."),
       ],
       [
           ("T1572", [("the activity abuses the TryCloudflare feature that allows an attacker to create a one-time tunnel without creating an account", 7)], "Tunnel used for staging."),
           ("T1059.005", [("When executed, the LNK/VBS executes a BAT or CMD file", 9)], "VBS role unclear."),
           ("T1036", [("Typically in campaigns, a benign PDF is displayed to the user to appear legitimate.", 9)], "Decoy PDF."),
       ])

# ---------------------------------------------------------------- S39 Brazilian fileless banking trojan
report("S39", "Fileless Banking Trojan Downloads Info Stealers.txt",
       "Fileless banking trojan targeting Brazilian banks (Trend Micro)",
       "Batch/PowerShell downloader, fake lock screen, RADMIN, browser extension.",
       [
           ("T1059.003", [("a fileless malware with a batch file", 1)], "Batch."),
           ("T1105", [("to download the PowerShell codes", 6)], "Downloads code."),
           ("T1059.001", [("The script downloads and executes the PowerShell from the URL", 7)], "PowerShell."),
           ("T1036.005", [("the renamed files seemingly appear as valid Windows functions such as executables and image files", 6)], "Renamed to look legitimate."),
           ("T1547.001", [("It drops .LNK files in the Startup folder", 9)], "Startup folder."),
           ("T1529", [("forcing the system to restart after three minutes", 9)], "Forced reboot."),
           ("T1056.002", [("It also creates a lock screen that forces the user to enter their user name and password.", 9)], "Fake credential prompt."),
           ("T1041", [("which it sends to the command and control (C&C) server", 9)], "Credentials to C2."),
           ("T1070.004", [("immediately hides its malicious routine by deleting all dropped and created files and folders in the Startup folder", 9)], "File deletion."),
           ("T1114.001", [("This trojan opens Outlook to gather stored email addresses that it then sends to the C&C server.", 9)], "Local email collection."),
           ("T1219", [("The malware also drops and installs the hack tool RADMIN", 11)], "RADMIN."),
           ("T1112", [("It hides all its remote access activities via a configuration registry", 11)], "Registry configuration."),
           ("T1547.009", [("it deletes all the Google .LNK files and replaces it with a malicious .LNK", 13)], "Shortcut modification."),
           ("T1176.001", [("hiding it as Google Chrome extensions", 13)], "Browser extension."),
           ("T1622", [("and stops if it detects open developer tools or debuggers", 13)], "Debugger check."),
           ("T1082", [("The trojan terminates itself when the environment runs on Windows versions different or lower than 7, 8, 8.1, and 10", 14)], "OS version check."),
       ],
       [
           ("T1185", [("It monitors the websites that the user visits", 13)], "Website monitoring."),
           ("T1555.003", [("GoogleChrome Login Data", 14)], "Chrome login data library."),
           ("T1573", [("OPENSSL for its encrypted data network transfer to C&C", 14)], "Encrypted C2."),
       ])

# ---------------------------------------------------------------- S40 MSI custom actions
report("S40", "Abuse of Custom Actions in Windows Installer MSI.txt",
       "Malicious MSI custom actions delivering banking malware (Trend Micro)",
       "MSI with JS custom actions, AutoIt loader, Avira side-loading, Brazil targeting.",
       [
           ("T1218.007", [("Malicious actors can abuse custom actions in these files to execute malicious scripts", 3)], "Msiexec custom actions."),
           ("T1059.007", [("We discovered JScript/VBScript codes within several samples of malicious *.msi files.", 5)], "JScript."),
           ("T1105", [("accesses the URL", 9), ("to download files", 9)], "Downloads files."),
           ("T1529", [("The malware can also initiate a system shutdown.", 15)], "Shutdown."),
           ("T1140", [("It also downloads an encrypted .zip file then decrypts it by using XOR with hardcoded 0x29.", 16)], "XOR decryption."),
           ("T1027.013", [("It also downloads an encrypted .zip file", 16)], "Encrypted archive."),
           ("T1059.010", [("The trojan executes the freeware automation language AutoIt, with parameter of AutoIt script", 19)], "AutoIt."),
           ("T1620", [("for loading DLL in memory and modified it for self-use", 23)], "In-memory DLL load."),
           ("T1574.001", [("Currently, the malware downloads archives that contain multicomponent (DLL side-loading) malware.", 54)], "Side-loading."),
           ("T1083", [("Some even check for the following folder names", 25)], "Folder checks."),
           ("T1036.005", [("The files were disguised as Adobe Acrobat Reader DC", 30)], "Adobe disguise."),
           ("T1566.001", [("The email contains text written in Portuguese and is written concisely, indicating an attachment and asking the recipient to treat it urgently.", 33)], "Spam attachment."),
           ("T1036.008", [("in the said URL is, in fact, an archive when downloaded", 33)], "PNG that is an archive."),
           ("T1614", [("The malicious payload targets Brazil and Portugal by checking country codes", 37)], "Location check."),
       ],
       [
           ("T1059.005", [("From Orca MSI Editor: CustomAction contains VBScript", 48)], "VBScript in another sample."),
           ("T1480", [("and will drop the file as an infection marker instead", 16)], "Infection marker."),
           ("T1055", [("to load malicious code into it", 24)], "Code loaded into Avira process."),
           ("T1553.002", [("files digitally signed by Avira", 19)], "Signed legitimate files."),
       ])


# ---------------------------------------------------------------- fourth batch S41-S50 (added 2026-12-02)
# ---------------------------------------------------------------- S41 TransferLoader / TA829
report("S41", "10_Things_I_Hate_About_Attribution_RomCom_vs._TransferLoader.txt",
       "TA829 (RomCom) vs UNK_GreenSec TransferLoader (Proofpoint)",
       "Two clusters sharing delivery infrastructure; both infection chains are the subject of the report.",
       [
           ("T1585.002", [("use the service to relay traffic to new accounts at freemail providers to then send to targets", 20)], "New freemail sender accounts."),
           ("T1566.002", [("The email bodies commonly contain either a link, or a PDF with a link, to what the sender claims to be a resume or portfolio, hosted on an actor-controlled server.", 63)], "Phishing link."),
           ("T1204.001", [("Upon opening the link, a series of redirectors routes real users to a landing page that spoofs OneDrive or Google Drive.", 26)], "User follows the link."),
           ("T1204.002", [("It is invalidly signed and uses a PDF reader icon to convince the target to execute it.", 33)], "User runs the downloaded loader."),
           ("T1036", [("Like SlipScreen, the TransferLoader executable has a PDF icon and filename consistent with the job-seeking theme.", 66)], "PDF icon and filename."),
           ("T1553.002", [("Once the download button is clicked, a signed executable is downloaded from an IPFS webshare.", 66)], "Signed loader."),
           ("T1027.002", [("its crypter is updated for each campaign, making static detection difficult", 33)], "Crypter."),
           ("T1497.002", [("after an initial registry check is made to ensure the targeted computer has at least 55 recent documents", 34)], "Recent-documents check against sandboxes."),
           ("T1012", [("after an initial registry check is made to ensure the targeted computer has at least 55 recent documents", 34)], "Registry query."),
           ("T1480", [("The malware will only run if the strings expected remain in the filename.", 70)], "Filename guardrail."),
           ("T1480.001", [("by encrypting follow-on payloads with keys derived from information about the victim host", 47)], "Host-keyed payload encryption."),
           ("T1140", [("SlipScreen decrypts and loads shellcode into its own memory space", 34),
                      ("The Base32-decoded data is then decrypted using a custom AES implementation", 73)], "Decrypts next stage."),
           ("T1620", [("uses a shellcode loader to deploy a newer version of SingleCamper backdoor into memory", 58)], "In-memory loading."),
           ("T1027", [("The strings are XOR-encrypted to assist obfuscation.", 69)], "Encrypted strings."),
           ("T1027.007", [("The malware dynamically resolves API hashes from 64bit DLLs", 72)], "API hashing."),
           ("T1105", [("The RustyClaw DLL will then beacon to the C2 server to download the DustyHammock backdoor to that file location", 38)], "Downloads the backdoor."),
           ("T1112", [("then sets a registry key to store the path to the next-stage payload", 38)], "Registry modification."),
           ("T1546.015", [("The set registry key will execute the DustyHammock backdoor as part of its restart, via COM hijacking.", 38)], "COM hijacking."),
           ("T1027.011", [("split into chunks, and then written to multiple locations in the registry", 50)], "Payload stored in the registry."),
           ("T1059.003", [("DustyHammock is a minimalist backdoor that can run commands via cmd.exe", 43)], "cmd.exe commands."),
           ("T1016", [("which effectively operated as a wrapper for Window functions ipconfig, systeminfo, and tasklist", 45)], "ipconfig."),
           ("T1082", [("which effectively operated as a wrapper for Window functions ipconfig, systeminfo, and tasklist", 45)], "systeminfo."),
           ("T1057", [("which effectively operated as a wrapper for Window functions ipconfig, systeminfo, and tasklist", 45)], "tasklist."),
           ("T1047", [("function to query WMI for information about the host", 48)], "WMI host queries."),
           ("T1071.001", [("MeltingClaw, will send a POST request to the C2 server", 50),
                          ("TransferLoader traffic uses custom HTTP headers", 84)], "HTTP C2."),
           ("T1095", [("as well as a TCP-based protocol to communicate with its C2 servers", 84)], "TCP C2 protocol."),
           ("T1070.004", [("the backdoor cleans up portions of the infection chain and deletes itself", 59)], "Self-deletion."),
           ("T1572", [("PLINK utility to set up SSH tunnels", 27)], "SSH tunnels."),
           ("T1583.001", [("The first-stage redirection domains for both actors were registered via Tucows", 83)], "Registered domains."),
       ],
       [
           ("T1566.001", [("either directly in the body or in an attached PDF", 23)], "PDF attachment only carries the link."),
           ("T1090", [("REM Proxy devices are likely rented to users to relay traffic.", 20)], "Relay for email sending, not C2."),
           ("T1608.001", [("downloading additional tooling from InterPlanetary File System (IPFS)", 61)], "Tools staged on IPFS."),
           ("T1608.005", [("a landing page that spoofs OneDrive or Google Drive", 26)], "Landing pages."),
           ("T1036.005", [("spoofed DataFileSystemDiagnostic", 45)], "Spoofed DLL name."),
           ("T1486", [("TransferLoader has been observed dropping Morpheus ransomware", 15)], "Ransomware follow-on; encryption not described."),
           ("T1583.003", [("UNK_GreenSec landing pages and C2 infrastructure are typically directly hosted on Aeza servers", 84)], "Hosting; acquisition not described."),
       ])

# ---------------------------------------------------------------- S42 LATRODECTUS
report("S42", "Spring_Cleaning_with_LATRODECTUS_A_Potential_Replacement_for_ICEDID.txt",
       "LATRODECTUS loader, possible ICEDID replacement (Elastic)",
       "Capability report; JS/WMI/MSI delivery, anti-analysis, discovery and download-execute handlers.",
       [
           ("T1059.007", [("oversized JavaScript files that utilize WMI", 8)], "JavaScript first stage."),
           ("T1047", [("oversized JavaScript files that utilize WMI", 8)], "WMI invokes msiexec."),
           ("T1218.007", [("install a remotely-hosted MSI file, remotely hosted on a WEBDAV share", 8)], "Msiexec remote MSI."),
           ("T1027.002", [("Our LATRODECTUS sample comes initially packed", 10)], "Packed sample."),
           ("T1036.005", [("with file information masquerading as a component to Bitdefender", 10)], "Masquerades as Bitdefender component."),
           ("T1027", [("All of the strings within LATRODECTUS are protected using a straightforward algorithm on the encrypted bytes", 13)], "Encrypted strings."),
           ("T1027.007", [("LATRODECTUS obfuscates the majority of its imports until runtime.", 22)], "Runtime import resolution."),
           ("T1622", [("The first monitors for a debugger by looking for the BeingDebugged flag inside the Process Environment Block (PEB).", 28)], "Debugger check."),
           ("T1497.001", [("In order to avoid sandboxes or virtual machines that may have a low number of active processes, two validation checks are used", 29)], "Process-count sandbox check."),
           ("T1480.002", [("as the mutex to prevent re-infection on the host", 39)], "Mutex."),
           ("T1053.005", [("LATRODECTUS sets up a scheduled task for persistence using the Windows Component Object Model (COM).", 58)], "Scheduled task."),
           ("T1070.004", [("The technique allows LATRODECTUS to delete itself while the process is still running using an alternate data stream.", 61)], "Self-deletion."),
           ("T1573.001", [("LATRODECTUS encrypts its requests using base64 and RC4 with a hardcoded password of", 65)], "RC4 C2."),
           ("T1132.001", [("LATRODECTUS encrypts its requests using base64 and RC4 with a hardcoded password of", 65)], "Base64 C2."),
           ("T1071.001", [("The first POST request over HTTPS that includes victim information along with configuration details", 66)], "HTTPS C2."),
           ("T1083", [("This command handler will retrieve a list of the contents of the user", 82)], "Desktop listing."),
           ("T1041", [("This data will be encrypted and appended to the outbound beacon request.", 83)], "Data sent over C2."),
           ("T1057", [("collects the entire running process ancestry from the infected machine via the CreateToolhelp32Snapshot API", 86)], "Process listing."),
           ("T1059.003", [("C:\\Windows\\System32\\cmd.exe /c ipconfig /all", 89)], "cmd.exe."),
           ("T1016", [("C:\\Windows\\System32\\cmd.exe /c ipconfig /all", 89)], "ipconfig."),
           ("T1082", [("C:\\Windows\\System32\\cmd.exe /c systeminfo", 90)], "systeminfo."),
           ("T1482", [("C:\\Windows\\System32\\cmd.exe /c nltest /domain_trusts", 91)], "Domain trusts."),
           ("T1018", [("C:\\Windows\\System32\\cmd.exe /c net view /all /domain", 93)], "net view."),
           ("T1069.002", [("net group \"Domain Admins\" /domain", 95)], "Domain groups."),
           ("T1518.001", [("Path AntiVirusProduct Get * /Format:List", 96)], "Antivirus discovery."),
           ("T1033", [("C:\\Windows\\System32\\cmd.exe /c whoami /groups", 99)], "whoami."),
           ("T1105", [("This handler downloads a PE file from the C2 server then writes the content to disk", 112)], "Download and execute."),
           ("T1218.011", [("and executes the DLL using rundll32.exe.", 114)], "Rundll32."),
           ("T1620", [("allocates and copies the shellcode into memory then directly calls it with a new thread pointing at the shellcode.", 116)], "Shellcode run in memory."),
       ],
       [
           ("T1566", [("Elastic Security Labs observed an increase in email campaigns delivering LATRODECTUS", 8)], "Email delivery; attachment or link not stated."),
           ("T1027.001", [("oversized JavaScript files", 8)], "Oversized scripts imply padding."),
           ("T1564.004", [("using an alternate data stream", 61)], "ADS used for self-deletion, not hiding."),
           ("T1036.004", [("In our sample, the task name is hardcoded as Updater", 59)], "Generic task name; intent not stated."),
       ])

# ---------------------------------------------------------------- S43 Amadey via GitHub
report("S43", "phase_5__thn__hackers_use_github_repositories_to_host_amadey_malware_and_data_stealers_bypassing_filters.txt",
       "Amadey and Emmenhtal payloads hosted on GitHub (The Hacker News)",
       "Short news article; SquidLoader and phishing round-up are side stories (review).",
       [
           ("T1608.001", [("used fake GitHub accounts to host payloads, tools, and Amadey plug-ins", 8)], "Payloads staged on GitHub."),
           ("T1105", [("downloads various custom payloads from public GitHub repositories operated by the threat actors", 9)], "Downloads payloads."),
           ("T1059.007", [("Some of the JavaScript files present in the GitHub repositories have been found to be identical to the Emmenthal scripts", 14)], "Emmenhtal JavaScript."),
           ("T1059.006", [("Also discovered in the GitHub repositories is a Python script that likely represents an evolution of Emmenhtal", 15)], "Python script."),
           ("T1059.001", [("incorporating an embedded PowerShell command to download Amadey from a hard-coded IP address", 15)], "PowerShell download."),
           ("T1082", [("Amadey can collect system information", 12)], "System information."),
       ],
       [
           ("T1102", [("downloads various custom payloads from public GitHub repositories", 9)], "GitHub hosts payloads; C2 over web service not stated."),
           ("T1585", [("used fake GitHub accounts", 8)], "Accounts created; type not detailed."),
           ("T1555", [("such as credential theft or screenshot capture", 12)], "Plugin capability in general."),
           ("T1113", [("such as credential theft or screenshot capture", 12)], "Plugin capability in general."),
           ("T1566", [("an email phishing campaign that used invoice payment and billing-related lures to distribute SmokeLoader via Emmenhtal", 10)], "Related SmokeLoader campaign."),
           ("T1497", [("anti-analysis, anti-sandbox, and anti-debug techniques", 18)], "SquidLoader side story."),
           ("T1622", [("anti-analysis, anti-sandbox, and anti-debug techniques", 18)], "SquidLoader side story."),
           ("T1055", [("inject the next-stage payload", 18)], "SquidLoader side story."),
       ])

# ---------------------------------------------------------------- S44 Hancitor
report("S44", "r00181__phase_1__mandiant__hancitor_aka_chanitor_observed_using_multiple_attack_approaches_mandiant_google_cloud_blog.txt",
       "Hancitor macro delivery approaches (FireEye/Mandiant)",
       "Macro documents with API-callback shellcode and hidden PowerShell; Pony/Vawtrak follow-on.",
       [
           ("T1566.001", [("The malicious document used to deliver the Hancitor executable was observed being distributed as an attachment in email spam.", 2)], "Spam attachment."),
           ("T1059.005", [("The attachment in these emails is a weaponized Microsoft Office document containing a malicious macro", 3)], "VBA macro."),
           ("T1204.002", [("a typical luring mechanism is employed instructing the victim to enable macros", 5)], "User enables macros."),
           ("T1106", [("The macro used to deliver Hancitor calls the native Windows API", 7),
                      ("Hancitor samples may use the function EnumResourceTypesA to interpret and execute shellcode", 9)], "Native API callbacks run shellcode."),
           ("T1059.001", [("The macro then combines fragments of code to make a PowerShell command.", 18)], "PowerShell."),
           ("T1027.010", [("extracts malicious code fragments from within the section_header of the embedded image and combines them into a PowerShell command on the fly", 18),
                          ("The malware authors have taken a very simple but interesting approach to obscure the PowerShell command text.", 20)], "Command obfuscation."),
           ("T1105", [("PowerShell obtains a payload from an attacker-controlled website in a ZIP archive format", 22),
                      ("it will communicate with an attacker-controller website to download a variant of the Pony malware", 29)], "Downloads payloads."),
           ("T1070.004", [("the macro code deletes the archive using the", 24)], "Deletes the archive."),
           ("T1547.001", [("creates a registry run key entry for persistence", 29)], "Run key."),
           ("T1555.003", [("Stealing autocomplete Intelliforms data, which may include user passwords", 31),
                          ("Accessing Mozilla saved passwords from", 35)], "Browser credentials."),
           ("T1071.001", [("with URLs ending with ls5/gate.php instead of ls4/gate.php", 27)], "HTTP gate C2."),
       ],
       [
           ("T1480", [("If this object is not found, the macro will exit without downloading additional payloads.", 12)], "Run-once lure check."),
           ("T1036", [("The malicious macro replaces the deleted image with another that displays the text", 16)], "Decoy error message."),
           ("T1555", [("helps to decrypt credentials from credential store", 33)], "Credential store not named."),
           ("T1114.001", [("theft via accessing Microsoft OMI Email configuration information", 37)], "Email configuration, not mail content."),
           ("T1012", [("registry entries related to storing Outlook Profile", 37)], "Registry read for Outlook profile."),
       ])

# ---------------------------------------------------------------- S45 Raspberry Robin
report("S45", "Raspberry Robin Malware Targets Telecom, Governments.txt",
       "Raspberry Robin USB worm with layered packing and fake payload (Trend Micro)",
       "USB LNK arrival, msiexec download, UAC bypass via ICM calibration, Tor client injection.",
       [
           ("T1091", [("Once the user connects the infected USB to the system, Raspberry Robin initially arrives as a shortcut or LNK file.", 7)], "Removable media."),
           ("T1204.002", [("When the LNK file is double-clicked, the Windows Shell", 8)], "User opens the LNK."),
           ("T1059.003", [("Cmd.exe then interprets anything after the switch /c as a command and executes it", 8)], "cmd.exe."),
           ("T1218.007", [("The LNK file contains a command line that runs a legitimate executable to download a Windows Installer (MSI) package.", 7)], "Msiexec."),
           ("T1105", [("The malware is downloaded, treats the downloaded data as an MSI (Windows Installer) file", 9)], "Download."),
           ("T1027.002", [("main malware itself is packed multiple times, with each layer heavily obfuscated", 15)], "Multi-layer packing."),
           ("T1027", [("Another obfuscation technique used to hide the main malware obfuscates the call to other subroutines.", 18)], "Code obfuscation."),
           ("T1497", [("it loads the fake payload once it detects sandboxing tools to evade security and analytics tools", 4)], "Sandbox detection."),
           ("T1090.003", [("subsequently connects to the Tor network", 4)], "Tor."),
           ("T1112", [("it proceeds to write the string value", 32)], "Registry infection marker."),
           ("T1082", [("then gathers system information: the computer name, current username, processor brand, and display device names", 32)], "System information."),
           ("T1033", [("then gathers system information: the computer name, current username, processor brand, and display device names", 32)], "Current user."),
           ("T1573.001", [("the data is encrypted using RC4 with a hard-coded key", 32)], "RC4."),
           ("T1071.001", [("The system information is then appended to the URL", 32)], "HTTP."),
           ("T1547.001", [("It also sets the following registry entry to enable its automatic execution at system startup.", 55)], "RunOnce keys."),
           ("T1548.002", [("it executes the dropped copy as Administrator using a UAC (User Account Control) bypass technique", 62)], "UAC bypass."),
           ("T1518.001", [("It first checks whether atcuf32.dll, aswhook.dll, and avp.exe are loaded in the system.", 63)], "Security product check."),
           ("T1218.011", [("rundll32.exe SHELL32,ShellExec_RunDLL", 64)], "Rundll32."),
           ("T1218.008", [("C:\\Windows\\system32\\ODBCCONF.EXE", 64)], "Odbcconf."),
           ("T1559.001", [("It then creates an elevated COM object for CMLuaUtil", 65)], "Elevated COM."),
           ("T1070", [("Afterward, it sets the registry value DisplayCalibrator to", 68)], "Restores registry value to hide activity."),
           ("T1036.005", [("the real payload randomly selects a name among these first", 109)], "Legitimate process names."),
           ("T1055.012", [("It then creates a suspended process, injects the code of the Tor client, resumes the process", 113)], "Process hollowing."),
           ("T1622", [("anti-debugging technique using ThreadHideFromDebugger", 121)], "Anti-debugging."),
       ],
       [
           ("T1047", [("we have also seen wmic.exe used in other samples", 7)], "Other samples."),
           ("T1218.010", [("REGSVR /u /s", 57)], "Regsvr in run value."),
           ("T1016", [("it checks if the system is linked to a domain by checking the existence of the environment variable USERDNSDOMAIN", 33)], "Domain membership check in fake payload."),
       ])

# ---------------------------------------------------------------- S46 UpCrypter
report("S46", "phase_6__thn__phishing_campaign_uses_upcrypter_in_fake_voicemail_emails_to_deliver_rat_payloads.txt",
       "UpCrypter loader via fake voicemail emails (The Hacker News)",
       "Short news article; Google Classroom and LOTS phishing are side stories (review).",
       [
           ("T1566.002", [("carefully crafted emails to deliver malicious URLs linked to convincing phishing pages", 8)], "Phishing link."),
           ("T1204.001", [("deceive recipients into clicking on links that direct to fake landing pages", 11)], "User clicks link."),
           ("T1204.002", [("These pages are designed to entice recipients into downloading JavaScript files that act as droppers for UpCrypter.", 8)], "User runs the JS file."),
           ("T1059.007", [("JavaScript files that act as droppers for UpCrypter", 8)], "JavaScript dropper."),
           ("T1027", [("The downloaded payload is a ZIP archive containing an obfuscated JavaScript file", 13)], "Obfuscated script."),
           ("T1016.001", [("but only after confirming internet connectivity", 13)], "Connectivity check."),
           ("T1057", [("scanning running processes for forensic tools, debuggers, or sandbox environments", 13)], "Process scan."),
           ("T1497.001", [("scanning running processes for forensic tools, debuggers, or sandbox environments", 13),
                          ("conducts anti-analysis and anti-virtual machine checks", 15)], "Sandbox/VM checks."),
           ("T1105", [("which subsequently contacts an external server to fetch the next-stage malware", 13)], "Download."),
           ("T1027.003", [("embedded within a harmless-looking image, a technique called steganography", 14)], "Steganography."),
           ("T1059.001", [("an obfuscated PowerShell script, a DLL, and the main payload", 15)], "PowerShell."),
           ("T1620", [("thus allowing the malware to be run without writing it to the file system", 16)], "Fileless in-memory execution."),
       ],
       [
           ("T1622", [("scanning running processes for forensic tools, debuggers", 13)], "Debugger process check."),
           ("T1656", [("fetching and embedding the domain's logo within the page content to reinforce authenticity", 12)], "Lure page imitates the victim's brand."),
           ("T1566", [("a large-scale phishing campaign abusing Google Classroom", 18)], "Side story."),
       ])

# ---------------------------------------------------------------- S47 DanaBot v4
report("S47", "New_Year_New_Version_of_DanaBot.txt",
       "DanaBot version 4 (Proofpoint)",
       "Loader/main component analysis, binary C2, warez-site bundle distribution.",
       [
           ("T1140", [("A loader component (EXE) decrypts, decompresses, and executes a secondary component (DLL)", 13)], "Decrypts component."),
           ("T1070.004", [("The secondary component removes the loader and reruns itself", 15)], "Removes loader."),
           ("T1027", [("Some strings are constructed one character at a time", 20)], "Stack strings."),
           ("T1027.007", [("Some Windows API functions are resolved at run-time", 22)], "Runtime API resolution."),
           ("T1547.001", [("Persistence is maintained by creating an LNK file that executes the main component in the user", 26)], "Startup folder."),
           ("T1547.009", [("Persistence is maintained by creating an LNK file that executes the main component in the user", 26)], "LNK persistence."),
           ("T1090.003", [("DanaBot has functionality to switch to TOR-based C&C.", 73)], "Tor C2."),
           ("T1095", [("It is still a binary protocol using mostly TCP port 443.", 79)], "Binary TCP protocol."),
           ("T1573.001", [("Data is encrypted with AES-256 in CBC mode using a generated session key.", 90)], "AES."),
           ("T1573.002", [("the session key is randomly generated and encrypted with RSA", 90)], "RSA."),
           ("T1555.003", [("The stealer component steals credentials from various software such as web browsers and File Transfer Protocol (FTP) clients.", 120),
                          ("saved username and password values", 162)], "Browser credentials."),
           ("T1082", [("The system information component collects system information", 120)], "System information."),
           ("T1113", [("send arbitrary data such as an initial screenshot", 123)], "Screenshot."),
           ("T1041", [("This command is used to send arbitrary data such as an initial screenshot and report from the stealer/system information components to the C&C server.", 123)], "Exfil over C2."),
           ("T1105", [("File records are used to download files or modules to execute.", 130)], "Downloads modules."),
           ("T1218.010", [("regsvr32.exe", 132)], "Regsvr32."),
           ("T1218.011", [("rundll32.exe", 134)], "Rundll32."),
           ("T1055", [("Process injection into secondary component using running mode 2", 138)], "Process injection."),
           ("T1027.013", [("a password-protected archive containing the initial dropper for the malware bundle", 154)], "Password-protected archive."),
           ("T1539", [("credit card-related information, and cookies", 162)], "Cookies."),
           ("T1518", [("installed software", 166)], "Installed software."),
       ],
       [
           ("T1059.003", [("This includes functionality such as command shell, file system access, screen/keyboard/mouse access, and SOCKS proxy.", 127)], "Version 3 panel; assumed for v4."),
           ("T1090", [("This includes functionality such as command shell, file system access, screen/keyboard/mouse access, and SOCKS proxy.", 127)], "SOCKS proxy; assumed for v4."),
           ("T1056.001", [("Keylogging", 145)], "Suspected module."),
           ("T1185", [("Person-in-the-browser functionality along with web injects", 141)], "Suspected module."),
           ("T1204.002", [("supposedly offer software keys and cracks for a free download", 151)], "Victims run warez bundles; not described."),
           ("T1496.001", [("appears to be an AutoIT cryptocurrency miner", 171)], "Not analyzed."),
           ("T1005", [("related to cryptocurrency wallets and exchanges", 168)], "Not confirmed."),
       ])

# ---------------------------------------------------------------- S48 TargetCompany FUD packers
report("S48", "TargetCompany Ransomware Abuses FUD Obfuscator Packers.txt",
       "TargetCompany ransomware and Remcos with FUD batch/PowerShell packers (Trend Micro)",
       "SQL server exploitation, BatCloak-style packer loader, Metasploit.",
       [
           ("T1190", [("the latest variant starts with the exploitation of vulnerable SQL servers to persistently deploy its first stage", 3)], "SQL server exploitation."),
           ("T1027.002", [("these deployments are implementing fully undetectable (FUD) packers to their binaries", 1)], "FUD packers."),
           ("T1059.003", [("Using a batch file as an outer layer", 14)], "Batch."),
           ("T1059.001", [("decoding and loading using PowerShell to make a LOLBins execution", 14)], "PowerShell."),
           ("T1140", [("decoding and loading using PowerShell", 14), ("only used decompression to unpack the payload", 27)], "Decoding."),
           ("T1105", [("as it downloads and deploys the TargetCompany ransomware still wrapped in an FUD packer", 21)], "Download."),
           ("T1098.007", [("localgroup administrators [~redacted] /ad", 23)], "Added to local administrators."),
           ("T1071.001", [("commonly characterized by a connection to a command-and-control (C&C) server with a", 30)], "HTTP ap.php C2."),
           ("T1027", [("Considering the uses for obfuscation of the different batch files", 31)], "Obfuscated batch files."),
       ],
       [
           ("T1486", [("deploys the TargetCompany ransomware", 21)], "Encryption not described."),
           ("T1136.001", [("it is interesting to see it leverage Metasploit to do the following:", 16)], "Local account only in a bullet list."),
           ("T1562.001", [("it is interesting to see it leverage Metasploit to do the following:", 16)], "GMER/IObit/PowerTool listed; intent not stated."),
       ])

# ---------------------------------------------------------------- S49 Emotet OneNote
report("S49", "r00028__phase_2__talos__emotet_resumes_spam_operations_switches_to_onenote.txt",
       "Emotet resumes spam, switches to OneNote (Cisco Talos)",
       "Padded Word documents, then OneNote with VBScript/JavaScript downloaders.",
       [
           ("T1566.001", [("They typically contained an attached ZIP archive containing a Microsoft Word document.", 6),
                          ("requested that the recipient complete the attached form", 13)], "Spam attachments."),
           ("T1027.001", [("Emotet was leveraging heavily padded Microsoft Word documents in an attempt to evade detection.", 5)], "Padding."),
           ("T1059.005", [("The Word documents in this campaign contained malicious VBA macros", 11),
                          ("an embedded WSF script linked behind the view button containing malicious VBScript code is executed", 15)], "VBA/VBScript."),
           ("T1105", [("retrieving the Emotet payload from attacker-controlled distribution servers", 11)], "Download."),
           ("T1204.002", [("prompting the user to click inside the document to view the file", 14)], "User clicks."),
           ("T1059.007", [("the embedded object inside of the OneNote files contained JavaScript instead of VBScript", 17)], "JavaScript."),
           ("T1027", [("This object is a heavily obfuscated JavaScript downloader", 19)], "Obfuscated downloader."),
       ],
       [
           ("T1656", [("Internal Revenue Service (IRS) and requested that the recipient complete the attached form", 13)], "IRS impersonation in the lure."),
           ("T1036", [("the attacker has embedded a clickable object behind the lure image", 18)], "Hidden object behind lure."),
       ])

# ---------------------------------------------------------------- S50 macro shortcut hijack
report("S50", "Malicious Macro Hijacks Desktop Shortcuts.txt",
       "Macro hijacking desktop shortcuts to install Ammyy Admin (Trend Micro)",
       "Macro document, LNK replacement, service, certutil decode, SMTP exfiltration.",
       [
           ("T1204.002", [("The content instructs the user to enable macros to open the full document.", 6)], "User enables macros."),
           ("T1059.005", [("Once the user enables macros, it then tries to search for shortcut files on the user", 10)], "Macro."),
           ("T1083", [("Once the user enables macros, it then tries to search for shortcut files on the user", 10)], "Shortcut search."),
           ("T1547.009", [("which it replaces with one that points to its downloaded malware", 1)], "Shortcut modification."),
           ("T1105", [("it downloads the malware according to its name and environment from Google Drive and GitHub", 10)], "Download."),
           ("T1543.003", [("then starts a service called WPM Provider Host", 25)], "Windows service."),
           ("T1036.004", [("then starts a service called WPM Provider Host", 25)], "Service named like WMI provider host."),
           ("T1070", [("it recovers the previously replaced shortcut files in the desktop and quick launch to cover its tracks", 27)], "Restores shortcuts to cover tracks."),
           ("T1140", [("The certutil will decode the wsvchost.key (also found in the archive) to wsvchost.exe.", 30)], "Certutil decode."),
           ("T1219", [("Wsvchost.exe is actually Ammyy Admin 3.5, a known remote admin tool.", 30)], "Remote admin tool."),
           ("T1059.001", [("It then runs the shell script stop_ammmyy.ps1", 32)], "PowerShell script."),
           ("T1560.001", [("use WinRAR to compress the dump files into two files", 36)], "WinRAR archive."),
           ("T1071.003", [("The two files are sent back to the malware actor as attachments with some system information and execution logs via SMTP.", 38)], "SMTP."),
           ("T1048", [("The two files are sent back to the malware actor as attachments with some system information and execution logs via SMTP.", 38)], "Exfiltration by mail."),
       ],
       [
           ("T1489", [("which forces whatever Ammyy processes that were already working before the attack to stop", 32)], "Stops processes, not services."),
           ("T1074.001", [("which it places in one", 36)], "Local staging folder."),
           ("T1608.001", [("from Google Drive and GitHub", 10)], "Payloads hosted on cloud services."),
           ("T1082", [("with some system information and execution logs", 38)], "Content not detailed."),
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
