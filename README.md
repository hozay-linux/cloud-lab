# AWS Cloud Infrastructure & Security Automation Lab

A hands-on cloud engineering and security repository demonstrating Infrastructure as Code (IaC), automated Linux provisioning, and Python-based cloud security posture auditing.

## Architecture & Projects

### 1. Ephemeral Docker Host (`01-first-ec2/`)
* **Tech:** Terraform, AWS EC2, VPC Security Groups, Ubuntu 24.04, `cloud-init`, Docker
* **Security Controls:** Dynamically restricts SSH (port 22) ingress exclusively to the operator's current IPv4 `/32` CIDR block and enforces key-based authentication (`ed25519`).
* **Automation:** Bootstraps Docker and Docker Compose automatically via `user_data` so the node is ready for container workloads on first boot.

### 2. AWS Security & Cost Auditor (`02-python-auditor/`)
* **Tech:** Python 3, `boto3`, AWS IAM / EC2
* **Capabilities:**
  * Audits active EC2 instances across regions to prevent unintended cloud spend.
  * Scans VPC Security Groups for overly permissive `0.0.0.0/0` ingress rules on sensitive management ports (SSH/RDP).

## Quick Start

```bash
# Deploy EC2 lab node
cd 01-first-ec2
terraform init
terraform apply -var="my_ip=\$(curl -4 -s ifconfig.me)"

# Run Python security audit
cd ../02-python-auditor
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python audit.py
```
