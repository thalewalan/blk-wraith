# ⬡ blk-wraith

### Encrypted Binary Research & Cryptographic Analysis Framework

<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&amp;color=0:0D1117,50:2A1B3D,100:8A5CFF&amp;height=180&amp;section=header&amp;text=blk-wraith&amp;fontSize=44&amp;fontColor=E6E6FA&amp;animation=fadeIn&amp;fontAlignY=35&amp;desc=Encrypted%20Binary%20Research%20%26%20Cryptographic%20Analysis&amp;descAlignY=55&amp;descSize=14" width="100%" alt="blk-wraith animated gradient header" />
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&amp;weight=600&amp;size=18&amp;pause=1200&amp;color=BD5CFF&amp;center=true&amp;vCenter=true&amp;width=720&amp;lines=Authenticated+encryption.;Binary+research.;Cryptographic+engineering." alt="blk-wraith typing animation" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Encryption-AES--256--GCM-9b59ff?style=for-the-badge&amp;labelColor=0d1117" alt="AES-256-GCM">
  <img src="https://img.shields.io/badge/Platform-Windows-8a5cff?style=for-the-badge&amp;labelColor=0d1117" alt="Windows">
  <img src="https://img.shields.io/badge/Focus-Cryptographic%20Research-bd5cff?style=for-the-badge&amp;labelColor=0d1117" alt="Research">
  <img src="https://img.shields.io/badge/Use-Educational-6c3ce9?style=for-the-badge&amp;labelColor=0d1117" alt="Educational">
</p>

---

## ◈ Overview

**blk-wraith** is a cryptographic research framework focused on authenticated encryption, binary file handling, and secure data management.

The project explores the application of AES-256-GCM authenticated encryption to binary research artifacts, with particular emphasis on confidentiality, integrity verification, and secure key management.

Designed with modularity and security engineering principles in mind, blk-wraith provides a foundation for studying modern cryptographic techniques and Windows binary analysis within isolated laboratory environments.

Its design emphasizes:

- Authenticated encryption using AES-256-GCM.
- Secure handling of encryption keys.
- Binary file processing.
- Integrity verification.
- Modular Windows-oriented research components.

---

## ⌬ Features

### 🔐 Cryptographic Architecture

- AES-256-GCM authenticated encryption.
- Confidentiality and integrity protection.
- Unique nonce generation.
- Authentication-tag verification.
- Secure key lifecycle management.

### 📦 Binary Research

- Binary file inspection.
- Structured file processing.
- PE metadata analysis.
- File integrity verification.
- Reproducible laboratory experiments.

### 🪟 Windows Research

- Windows PE format exploration.
- Memory-safety considerations.
- Windows API research.
- Binary structure inspection.
- Defensive endpoint-security experimentation.

### ⚙ Engineering Principles

- Modular architecture.
- Separation of cryptographic components.
- Input validation.
- Secure error handling.
- Reproducible testing.
- Clear separation between encryption and file processing.

---

## ⎔ Installation (Arch Linux / EndeavourOS)

`blk-wraith` is developed for Linux-based research environments and focuses on Windows binary artifacts. The following setup prepares a local Python environment on Arch Linux, EndeavourOS, or other Arch-based distributions.

### 1. Install System Dependencies

```bash
sudo pacman -Syu --needed git python python-pip
```

### 2. Clone the Repository

```bash
git clone https://github.com/thalewalan/blk-wraith.git
cd blk-wraith
```

### 3. Set Up the Python Environment

Use a virtual environment to keep project dependencies isolated from system packages:

```bash
python -m venv venv
source venv/bin/activate
pip install --upgrade pip
pip install pycryptodome
```

If the repository includes a `requirements.txt`, install the declared dependencies as well:

```bash
pip install -r requirements.txt
```

### 4. Configure Global Access

To run `blk-wraith` from any terminal directory, create a lightweight wrapper script in your local binary path:

```bash
mkdir -p ~/.local/bin

PROJECT_DIR="$(pwd)"

cat << EOF > ~/.local/bin/blk-wraith
#!/usr/bin/env bash
unset PYTHONPATH
unset PYTHONHOME
exec "$PROJECT_DIR/venv/bin/python" "$PROJECT_DIR/blk-wraith.py" "\$@"
EOF

chmod +x ~/.local/bin/blk-wraith
```

Ensure `~/.local/bin` is present in your `$PATH`. You can verify the installation by running:

```bash
blk-wraith --help
```

---

## ⏣ How it Works

blk-wraith explores a cryptographic workflow based on authenticated encryption.

### 1. Input Processing

A selected research file is read as binary data and prepared for offline processing.

### 2. Authenticated Encryption

AES-256-GCM is used to protect the contents.

The encryption process provides:

- Confidentiality through AES-256.
- Integrity verification through authentication tags.
- Protection against undetected modification.

### 3. Secure Key Management

Encryption keys are handled separately from encrypted artifacts.

The research implementation emphasizes:

- Secure key generation.
- Restricted key access.
- Avoidance of hardcoded secrets.
- Secure handling of sensitive material.

### 4. Integrity Verification

During decryption, the authentication tag is verified before plaintext is accepted.

Modified or corrupted encrypted data must fail authentication.

### 5. Binary Analysis

Research artifacts can subsequently be inspected using offline binary-analysis tools in an isolated laboratory environment.

---

## ⚛ Usage Examples

> The following examples illustrate a proposed offline file-encryption interface. They are illustrative rather than verified commands from an existing release.

### 1. Display Help

```bash
blk-wraith --help
```

### 2. Display Version

```bash
blk-wraith --version
```

### 3. Encrypt a Test File

```bash
blk-wraith encrypt \
  --input sample.bin \
  --output sample.bin.enc \
  --algorithm AES-256-GCM \
  --key-file lab.key
```

### 4. Decrypt a Test File

```bash
blk-wraith decrypt \
  --input sample.bin.enc \
  --output sample-recovered.bin \
  --key-file lab.key
```

### 5. Verify File Integrity

```bash
blk-wraith verify \
  --input sample.bin.enc
```

These examples demonstrate offline cryptographic file processing. They do not perform executable loading or execution.

---

## 🔬 Technical Stack

| Component                 | Technology                       |
| ------------------------- | -------------------------------- |
| Encryption                | AES-256-GCM                      |
| Cryptographic Operations  | Authenticated encryption         |
| Primary Research Platform | Windows                          |
| Binary Format             | PE                               |
| Key Management            | Secure external key handling     |
| Testing                   | Isolated laboratory environments |

---

## 🛡 Security Considerations

Cryptographic security depends on correct implementation and key management.

Important considerations include:

- Never reuse a GCM nonce with the same encryption key.
- Never hardcode production encryption keys.
- Verify authentication tags before accepting decrypted data.
- Protect key material against unauthorized access.
- Avoid logging sensitive cryptographic information.
- Use established cryptographic libraries rather than custom cryptographic primitives.

---

## 🗺 Development Roadmap

- [ ] AES-256-GCM encryption module.
- [ ] Authenticated decryption and integrity verification.
- [ ] Secure key-generation workflow.
- [ ] Binary file inspection module.
- [ ] Windows PE metadata analysis.
- [ ] Automated cryptographic test suite.
- [ ] Memory-safety testing.
- [ ] Technical documentation.
- [ ] Continuous integration.

---

## ⚠ Disclaimer

**blk-wraith is intended exclusively for educational research, cryptographic experimentation, defensive security analysis, and authorized laboratory environments.**

The project must only be used on files and systems that the user owns or has explicit permission to examine.

Unauthorized access, deployment, or use against third-party systems is prohibited.

The developers and contributors assume no responsibility for misuse or unlawful activities involving this software.

---

## 🤝 Contributing

Contributions are welcome!

Areas of interest include:

- Cryptographic implementation improvements.
- Binary-analysis research.
- Documentation.
- Security testing.
- Memory-safety improvements.
- Defensive security research.

All contributions should follow secure development practices.

---

## ✦ Credits & Inspiration

- **Conceptual inspiration:** [Kairos Evader](https://github.com/TeneBrae93/kairos_evader) by **Tyler Ramsbey** ([TeneBrae93](https://github.com/TeneBrae93)) — Kairos Sec / Hack Smarter.
- **Created by:** [thalewalan](https://github.com/thalewalan) — built out of curiosity, authorized lab research, and a focus on cryptographic/binary engineering.
- **Independence:** This is an independent personal project. It is not affiliated with or endorsed by Kairos Sec or Hack Smarter.

---

<p align="center">
  <strong>⬡ blk-wraith</strong>
  <br>
  <em>Exploring the intersection of cryptography and binary security research.</em>
  <br><br>
  Built for research. Designed with security in mind.
</p>
