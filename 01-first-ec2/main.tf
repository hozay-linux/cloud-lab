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
  type = string
}

data "aws_ami" "ubuntu" {
  most_recent = true
  owners      = ["099720109477"]

  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

# Upload your local SSH public key to AWS
resource "aws_key_pair" "arch_key" {
  key_name   = "jose-arch-key"
  public_key = file("~/.ssh/id_ed25519.pub")
}

resource "aws_security_group" "homelab_ssh" {
  name        = "homelab-ssh-only"
  description = "Allow SSH only from my home IP"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["${var.my_ip}/32"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_instance" "lab_server" {
  ami                    = data.aws_ami.ubuntu.id
  instance_type          = "t3.micro"
  key_name               = aws_key_pair.arch_key.key_name
  vpc_security_group_ids = [aws_security_group.homelab_ssh.id]

  # Cloud-init startup script: updates OS and installs Docker on boot
  user_data = <<-EOT
    #!/bin/bash
    apt-get update -y
    apt-get install -y docker.io docker-compose-v2
    systemctl enable --now docker
    usermod -aG docker ubuntu
  EOT

  tags = {
    Name = "Cloud-Homelab-Node"
  }
}

output "ssh_command" {
  value = "ssh -i ~/.ssh/id_ed25519 ubuntu@${aws_instance.lab_server.public_ip}"
}
