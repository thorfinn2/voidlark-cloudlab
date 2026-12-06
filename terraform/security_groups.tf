resource "aws_default_security_group" "lock" {
  vpc_id = aws_vpc.lab.id

  ingress = []
  egress  = []

  tags = {
    Name = "${var.name_prefix}-default-sg-locked"
  }
}

resource "aws_security_group" "app" {
  name        = "${var.name_prefix}-app"
  description = "Trafic applicatif HTTPS dans le VPC et vers S3"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "HTTPS depuis le VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "HTTPS vers le VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description     = "HTTPS vers le prefix list S3 du gateway endpoint"
    from_port       = 443
    to_port         = 443
    protocol        = "tcp"
    prefix_list_ids = [aws_vpc_endpoint.s3.prefix_list_id]
  }

  tags = {
    Name = "${var.name_prefix}-app"
  }
}

resource "aws_security_group" "admin" {
  name        = "${var.name_prefix}-admin"
  description = "SSH administration depuis le CIDR declare, jamais depuis Internet"
  vpc_id      = aws_vpc.lab.id

  ingress {
    description = "SSH depuis le CIDR admin"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }

  egress {
    description = "HTTPS vers le VPC"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "SSH vers les hotes du VPC"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  tags = {
    Name = "${var.name_prefix}-admin"
  }
}

# No instances are launched. The ENIs exist so each security group is
# attached to a network interface. LocalStack does not forward packets.
resource "aws_network_interface" "app" {
  subnet_id       = aws_subnet.private_a.id
  security_groups = [aws_security_group.app.id]
  description     = "ENI pedagogique du profil applicatif, sans instance"

  tags = {
    Name = "${var.name_prefix}-app-eni"
  }
}

resource "aws_network_interface" "admin" {
  subnet_id       = aws_subnet.public_a.id
  security_groups = [aws_security_group.admin.id]
  description     = "ENI pedagogique du profil bastion, sans instance"

  tags = {
    Name = "${var.name_prefix}-admin-eni"
  }
}
