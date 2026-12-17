mock_provider "aws" {}

run "creates_two_az_private_and_public_subnets" {
  command = plan

  assert {
    condition     = aws_vpc.main.enable_dns_hostnames == true
    error_message = "VPC must enable DNS hostnames for EKS."
  }

  assert {
    condition     = length(aws_subnet.private) == 2 && length(aws_subnet.public) == 2
    error_message = "Topology must provision two public and two private subnets."
  }

  assert {
    condition     = aws_subnet.public["0"].map_public_ip_on_launch == false
    error_message = "Public subnets must not auto-assign public IPs on launch."
  }
}

run "rejects_single_az_configuration" {
  command = plan

  variables {
    availability_zones = ["eu-north-1a"]
  }

  expect_failures = [
    var.availability_zones,
  ]
}
