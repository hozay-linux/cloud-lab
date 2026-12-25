terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-2"
}

variable "my_ip" {
  type        = string
  description = "Operator public IPv4 address for restricted SSH ingress"
}

variable "ssh_public_key" {
  type        = string
  description = "Text of the public SSH key"
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

resource "aws_key_pair" "arch_key" {
  key_name   = "jose-arch-key"
  public_key = var.ssh_public_key
}

resource "aws_security_group" "homelab_ssh" {
  name        = "homelab-ssh-only"
  description = "Allow SSH only from operator IPv4 CIDR"

  ingress {
    description = "Restricted SSH access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["${var.my_ip}/32"]
  }

  egress {
    description = "HTTPS out"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "HTTP out for Ubuntu updates"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

}

resource "aws_instance" "lab_server" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.micro"
  key_name               = aws_key_pair.arch_key.key_name
  vpc_security_group_ids = [aws_security_group.homelab_ssh.id]
  ebs_optimized          = true
  monitoring             = true

  # checkov:skip=CKV2_AWS_41: This lab server never calls AWS, so it gets no role at all.

  # Enforce IMDSv2 to prevent SSRF metadata credential theft
  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  # Encrypt root EBS volume at rest
  root_block_device {
    volume_type           = "gp3"
    volume_size           = 8
    encrypted             = true
    delete_on_termination = true
  }

  user_data = <<-EOT
    #!/bin/bash
    apt-get update -y
    apt-get install -y docker.io docker-compose-v2
    systemctl enable --now docker
    usermod -aG docker ubuntu
  EOT

  tags = {
    Name        = "Cloud-Homelab-Node"
    Environment = "Lab"
    ManagedBy   = "Terraform"
  }
}

output "ssh_command" {
  value = "ssh -i ~/.ssh/id_ed25519 ubuntu@${aws_instance.lab_server.public_ip}"
}
