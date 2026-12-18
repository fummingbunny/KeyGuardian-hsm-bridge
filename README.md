# KeyGuardian-hsm-bridge

Start with the [C++ service setup, tests and interview walkthrough](GUIDE.md).
The notes below refer to the original standalone prototype only.

## Legacy SoftHSM2 + OpenSSL 3.x Mini-Lab

This repository contains a minimal C++ program demonstrating PKCS#11 ECC key generation and signing with OpenSSL 3.x security features.

## Setup Instructions

1. Install SoftHSM2 and OpenSSL 3.x:
   ```bash
   # Ubuntu/Debian:
   sudo apt-get install softhsm2 libssl3
   
   # CentOS/RHEL/Fedora:
   sudo dnf install softhsm openssl-libs
