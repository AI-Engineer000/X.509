from certificates.services.lifecycle_service import (
    get_certificate_lifecycle
)


certificates = get_certificate_lifecycle()

print("\n========== X.509 CERTIFICATE LIFECYCLE ==========")
if not certificates:
    print("\nNo certificates found.")
else:
    for index, certificate in enumerate(certificates, start=1):
        print(f"\n----- CERTIFICATE {index} -----")
        print("Subject:", certificate["subject"])
        print("Serial Number:", certificate["serial_number"])
        print("Issued On:", certificate["issued_on"])
        print("Expires On:", certificate["expires_on"])
        print("Days Remaining:", certificate["days_remaining"])
        print("Current Status:", certificate["status"])
        print(
            "Renewal Recommended:",
            certificate["renewal_recommended"]
        )

print("\n========== LIFECYCLE REPORT COMPLETE ==========")
