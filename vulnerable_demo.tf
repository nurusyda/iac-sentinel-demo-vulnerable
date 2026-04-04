# ⚠️  DEMO FILE — intentionally contains security issues for IaC Sentinel to detect.
# Do NOT use this in production.

terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

# ── FLAW 1: Wildcard IAM policy (CRITICAL) ─────────────────────────────────
resource "aws_iam_policy" "overly_permissive" {
  name        = "demo-bad-policy"
  description = "Intentionally bad policy for IaC Sentinel demo"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"           # <-- CRITICAL: wildcard action
        Resource = "*"           # <-- CRITICAL: wildcard resource
      }
    ]
  })
}

resource "aws_iam_role" "demo_role" {
  name = "demo-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "bad_attach" {
  role       = aws_iam_role.demo_role.name
  policy_arn = aws_iam_policy.overly_permissive.arn
}

# ── FLAW 2: Public S3 bucket (HIGH) ──────────────────────────────────────
resource "aws_s3_bucket" "public_bucket" {
  bucket = "my-demo-public-bucket-12345"
}

resource "aws_s3_bucket_acl" "public_acl" {
  bucket = aws_s3_bucket.public_bucket.id
  acl    = "public-read"  # <-- HIGH: publicly readable
}

resource "aws_s3_bucket_public_access_block" "bad_access_block" {
  bucket                  = aws_s3_bucket.public_bucket.id
  block_public_acls       = false   # <-- HIGH: not blocking public ACLs
  block_public_policy     = false   # <-- HIGH: not blocking public policies
  ignore_public_acls      = false
  restrict_public_buckets = false
}

# ── FLAW 3: Open security group (HIGH) ────────────────────────────────────
resource "aws_security_group" "open_sg" {
  name        = "demo-open-sg"
  description = "Intentionally open security group"

  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # <-- HIGH: SSH open to the world
  }

  ingress {
    from_port   = 3306
    to_port     = 3306
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]  # <-- HIGH: MySQL open to the world
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

# ── FLAW 4: No CloudTrail (MEDIUM — detected at repo level) ───────────────
# Note: there is intentionally NO aws_cloudtrail resource in this file.
# IaC Sentinel will flag this as a MEDIUM severity issue.

# ── FLAW 5: Unencrypted RDS instance (HIGH) ──────────────────────────────
resource "aws_db_instance" "unencrypted_db" {
  identifier        = "demo-bad-db"
  engine            = "mysql"
  instance_class    = "db.t3.micro"
  allocated_storage = 20
  username          = "admin"
  password          = "SuperSecret123!"  # <-- HIGH: hardcoded credential
  storage_encrypted = false              # <-- HIGH: no encryption at rest
  publicly_accessible = true             # <-- HIGH: exposed to internet
  skip_final_snapshot = true
}

# ── A normal resource (should not be flagged) ────────────────────────────
resource "aws_s3_bucket" "private_bucket" {
  bucket = "my-demo-private-bucket-12345"
}

resource "aws_s3_bucket_public_access_block" "private_block" {
  bucket                  = aws_s3_bucket.private_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
