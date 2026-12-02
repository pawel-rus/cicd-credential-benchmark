terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
    local = {
      source  = "hashicorp/local"
      version = "~> 2.4"
    }
  }
}

provider "google" {
  project = var.gcp_project_id
  region  = var.gcp_region
  zone    = var.gcp_zone
}

# 1. Firewall rule: restrict SSH and benchmark web UIs strictly to the operator's IP
resource "google_compute_firewall" "benchmark_ingress" {
  name    = "${var.instance_name}-ingress"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22", "8081", "8200", "9001", "9095"]
  }

  source_ranges = [var.my_public_ip]
  target_tags   = ["benchmark-instance"]
}

# 2. GCP Compute Engine VM (default: n2-highmem-8 = 8 vCPU, 64 GB RAM; compatible with Free Trial quota)
resource "google_compute_instance" "benchmark_vm" {
  name         = var.instance_name
  machine_type = var.machine_type
  zone         = var.gcp_zone
  tags         = ["benchmark-instance"]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2404-lts-amd64"
      size  = var.disk_size_gb
      type  = "pd-ssd"
    }
  }

  network_interface {
    network = "default"
    access_config {
      # Ephemeral public IPv4 address
    }
  }

  metadata = {
    ssh-keys = "${var.ssh_user}:${file(pathexpand(var.ssh_public_key_path))}"
  }

  metadata_startup_script = <<-EOF
    #!/bin/bash
    set -euo pipefail

    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y \
      apt-transport-https ca-certificates curl gnupg lsb-release \
      python3 python3-venv python3-pip git jq tmux htop chrony

    systemctl enable --now chrony

    # Install official Docker Engine and Docker Compose v2 plugin
    install -m 0755 -d /etc/apt/keyrings
    if [ ! -f /etc/apt/keyrings/docker.asc ]; then
      curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
      chmod a+r /etc/apt/keyrings/docker.asc
    fi

    echo \
      "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu \
      $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
      tee /etc/apt/sources.list.d/docker.list > /dev/null

    apt-get update
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    systemctl enable --now docker
    usermod -aG docker "${var.ssh_user}" || true

    # Marker file signaling Ansible that VM bootstrap is complete
    touch /var/tmp/gcp_bootstrap_done
  EOF

  scheduling {
    automatic_restart   = true
    on_host_maintenance = "MIGRATE"
  }
}

# 3. Automatically generate ansible/inventory.ini with the provisioned VM's external IP
resource "local_file" "ansible_inventory" {
  filename = "${path.module}/../ansible/inventory.ini"
  content  = <<-EOT
    [gcp_benchmark]
    benchmark_vm ansible_host=${google_compute_instance.benchmark_vm.network_interface[0].access_config[0].nat_ip} ansible_user=${var.ssh_user} ansible_ssh_private_key_file=${pathexpand(var.ssh_private_key_path)}
  EOT
}
