"""Trusted ransomware recovery guidance."""


def get_recovery_guidance():

    return {
        "category": "ransomware",

        "immediate_actions": [
            "Disconnect the affected device from the network.",
            "Do not pay the ransom.",
            "Preserve ransom notes and relevant evidence.",
            "Contact trusted IT or cybersecurity support.",
            "Avoid connecting clean backup drives to the affected device."
        ],

        "recovery_options": [
            {
                "method": "Clean backup restoration",
                "description": (
                    "Restore files from a verified clean backup "
                    "after the threat has been contained."
                )
            },
            {
                "method": "Trusted decryptor",
                "description": (
                    "Check whether a trusted decryptor exists "
                    "for the identified ransomware variant."
                )
            },
            {
                "method": "Professional assistance",
                "description": (
                    "Seek qualified cybersecurity support "
                    "when safe recovery is uncertain."
                )
            }
        ],

        "trusted_resources": [
            {
                "name": "No More Ransom",
                "url": "https://www.nomoreransom.org/",
                "purpose": "Ransomware identification and decryptors"
            },
            {
                "name": "Emsisoft Decryptors",
                "url": "https://www.emsisoft.com/en/ransomware-decryption/",
                "purpose": "Supported ransomware decryption tools"
            },
            {
                "name": "CERT-In",
                "url": "https://www.cert-in.org.in/",
                "purpose": "Cybersecurity incident guidance"
            },
            {
                "name": "National Cyber Crime Reporting Portal",
                "url": "https://cybercrime.gov.in/",
                "purpose": "Report cybercrime in India"
            }
        ],

        "limitations": [
            "Not every ransomware variant has a decryptor.",
            "Successful recovery cannot be guaranteed.",
            "Backup restoration is not ransomware decryption.",
            "CyberFirstAid X does not automatically execute decryptors.",
            "Synthetic detection does not confirm an actual infection."
        ]
    }
