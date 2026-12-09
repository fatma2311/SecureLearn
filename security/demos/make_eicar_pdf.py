"""
Lecture 9 demo helper: writes eicar_test.pdf - a PDF header followed by the EICAR test string.
EICAR is a harmless, industry-standard text that antivirus programs detect as a "virus" so that
scanners can be tested without real malware (the assignment forbids real malware).
Your own antivirus may quarantine the created file; that is expected.
Usage:  python3 security/demos/make_eicar_pdf.py   then upload eicar_test.pdf as a submission.
"""
# Built from two halves so this source file itself is not flagged by antivirus software.
EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$" + r"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

with open("eicar_test.pdf", "wb") as output:
    output.write(b"%PDF-1.4\n" + EICAR.encode("ascii") + b"\n%%EOF\n")
print("eicar_test.pdf written")
