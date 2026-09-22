output "workers" {
  description = "Worker names, locations, addresses, identities, and persistent disks."
  value = {
    for name, instance in google_compute_instance.worker : name => {
      instance_name   = instance.name
      zone            = instance.zone
      private_ip      = instance.network_interface[0].network_ip
      public_ip       = instance.network_interface[0].access_config[0].nat_ip
      service_account = google_service_account.worker[name].email
      data_disk       = google_compute_disk.audit_data[name].name
      audit_root      = "/srv/audit-worker"
    }
  }
}

output "iap_ssh_commands" {
  description = "IAP SSH commands. They work only when enable_iap_ssh is true and the caller has the required IAM roles."
  value = {
    for name, instance in google_compute_instance.worker : name =>
    "gcloud compute ssh ${instance.name} --project=${var.project_id} --zone=${instance.zone} --tunnel-through-iap"
  }
}

output "requested_topology" {
  description = "Requested worker topology; Spot capacity is not guaranteed."
  value = {
    workers         = var.worker_count
    machine_type    = var.machine_type
    zones           = var.worker_zones
    iap_ssh_enabled = var.enable_iap_ssh
  }
}
