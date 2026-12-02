variable "gcp_project_id" {
  description = "Google Cloud Platform (GCP) project ID"
  type        = string
}

variable "gcp_region" {
  description = "GCP region (default: europe-west4 - Netherlands)"
  type        = string
  default     = "europe-west4"
}

variable "gcp_zone" {
  description = "GCP availability zone"
  type        = string
  default     = "europe-west4-a"
}

variable "instance_name" {
  description = "Compute Engine VM instance name"
  type        = string
  default     = "cicd-credential-benchmark-vm"
}

variable "machine_type" {
  description = "GCP machine type (n2-highmem-8 = 8 vCPU / 64 GB RAM for Free Trial; c2-standard-16 after Upgrade)"
  type        = string
  default     = "n2-highmem-8"
}

variable "disk_size_gb" {
  description = "Boot SSD disk size (pd-ssd) in GB"
  type        = number
  default     = 100
}

variable "my_public_ip" {
  description = "Operator public IPv4 address in CIDR notation, e.g. 83.12.34.56/32 (check with: curl -s ifconfig.me)"
  type        = string
}

variable "ssh_user" {
  description = "SSH username on the Ubuntu VM"
  type        = string
  default     = "pawel"
}

variable "ssh_public_key_path" {
  description = "Path to local SSH public key"
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

variable "ssh_private_key_path" {
  description = "Path to local SSH private key (written into ansible/inventory.ini)"
  type        = string
  default     = "~/.ssh/id_ed25519"
}
