# DUMMY infrastructure for scanner testing
resource "aws_s3_bucket" "patient_exports" {
  bucket = "meditrack-patient-exports"
  acl    = "public-read"
}

resource "aws_db_instance" "clinic" {
  engine              = "postgres"
  instance_class      = "db.t3.micro"
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_security_group" "admin" {
  name = "admin-access"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_policy" "app" {
  name   = "meditrack-app"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
