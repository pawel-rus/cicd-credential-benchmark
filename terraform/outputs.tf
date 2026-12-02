output "vm_external_ip" {
  description = "Public IPv4 address of the GCP instance"
  value       = google_compute_instance.benchmark_vm.network_interface[0].access_config[0].nat_ip
}

output "vm_machine_type" {
  description = "Provisioned GCP machine type"
  value       = google_compute_instance.benchmark_vm.machine_type
}

output "ssh_command" {
  description = "Ready-to-run SSH command"
  value       = "ssh -i ${pathexpand(var.ssh_private_key_path)} ${var.ssh_user}@${google_compute_instance.benchmark_vm.network_interface[0].access_config[0].nat_ip}"
}

output "ansible_command" {
  description = "Ready-to-run Ansible deployment command (execute from repository root)"
  value       = "ansible-playbook -i ansible/inventory.ini ansible/setup_gcp_env.yml -K"
}
