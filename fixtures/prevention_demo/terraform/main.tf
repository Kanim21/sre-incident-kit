# Demo only: every problem below is deliberate.
resource "aws_security_group" "payments_db" {
  name        = "payments-db"
  description = "Payments database"

  ingress {
    description = "Postgres from anywhere"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_db_instance" "payments" {
  identifier          = "payments"
  engine              = "postgres"
  instance_class      = "db.t3.medium"
  allocated_storage   = 50
  deletion_protection = false
  skip_final_snapshot = true
  # storage_encrypted is not set, so the data at rest is not encrypted
}
