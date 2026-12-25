terraform {
  backend "s3" {
    bucket = "driftwatch-state-nitin-007"
    key    = "terraform.tfstate"
    region = "ap-south-1"
  }
}

provider "aws" {
  region = var.aws_region
}

data "aws_vpc" "default" {
  default = true
}

data "aws_ami" "amazon_linux_2023" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-*-x86_64"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }

  filter {
    name   = "virtualization-type"
    values = ["hvm"]
  }
}

resource "aws_security_group" "fresh_instance" {
  name        = "driftwatch-fresh-instance"
  description = "Outbound-only security group for the DriftWatch fresh EC2 instance"
  vpc_id      = data.aws_vpc.default.id

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = {
    Name        = "driftwatch-fresh-instance"
    Environment = "Dev"
  }
}

resource "aws_instance" "fresh" {
  ami                    = data.aws_ami.amazon_linux_2023.id
  instance_type          = "t3.micro"
  vpc_security_group_ids = [aws_security_group.fresh_instance.id]

  root_block_device {
    encrypted             = true
    volume_type           = "gp3"
    volume_size           = 8
    delete_on_termination = true
  }

  metadata_options {
    http_tokens = "required"
  }

  tags = {
    Name        = "driftwatch-fresh-ec2"
    Environment = "Dev"
  }
}

resource "aws_s3_bucket" "fresh" {
  bucket = "driftwatch-demo-unmanaged"

  tags = {
    Name        = "driftwatch-fresh-bucket"
    Environment = "Dev"
  }
}

resource "aws_s3_bucket_public_access_block" "fresh" {
  bucket                  = aws_s3_bucket.fresh.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "fresh" {
  bucket = aws_s3_bucket.fresh.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_ownership_controls" "fresh" {
  bucket = aws_s3_bucket.fresh.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}
