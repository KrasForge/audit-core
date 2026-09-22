locals {
  workers = {
    for index in range(var.worker_count) :
    format("worker-%02d", index + 1) => {
      zone = element(var.worker_zones, index)
    }
  }

  common_labels = merge(
    {
      application = "audit-core"
      managed-by  = "terraform"
      workload    = "security-audit"
    },
    var.labels,
  )
}

resource "google_project_service" "compute" {
  project            = var.project_id
  service            = "compute.googleapis.com"
  disable_on_destroy = false
}

resource "google_project_service" "iam" {
  project            = var.project_id
  service            = "iam.googleapis.com"
  disable_on_destroy = false
}

resource "google_compute_network" "workers" {
  name                    = "${var.name_prefix}-workers"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"

  depends_on = [google_project_service.compute]
}

resource "google_compute_subnetwork" "workers" {
  name                     = "${var.name_prefix}-workers-${var.region}"
  region                   = var.region
  network                  = google_compute_network.workers.id
  ip_cidr_range            = var.subnet_cidr
  private_ip_google_access = true
}

# There are no general ingress rules. When explicitly enabled, this rule allows
# TCP/22 only through Google's Identity-Aware Proxy tunnel service.
resource "google_compute_firewall" "iap_ssh" {
  count = var.enable_iap_ssh ? 1 : 0

  name          = "${var.name_prefix}-iap-ssh"
  network       = google_compute_network.workers.name
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"]
  target_tags   = ["${var.name_prefix}-worker"]

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

# A service account per worker prevents accidental cross-worker identity reuse.
# No project roles are granted here; add narrowly scoped access when the target
# delivery and artifact-export mechanism is chosen.
resource "google_service_account" "worker" {
  for_each = local.workers

  account_id   = "${var.name_prefix}-${each.key}"
  display_name = "audit-core ${each.key}"
  description  = "Unprivileged identity for ${each.key}."
  project      = var.project_id

  depends_on = [google_project_service.iam]
}

resource "google_compute_disk" "audit_data" {
  for_each = local.workers

  name = "${var.name_prefix}-${each.key}-data"
  zone = each.value.zone
  type = var.data_disk_type
  size = var.data_disk_size_gb
  labels = merge(local.common_labels, {
    worker  = each.key
    purpose = "audit-data"
  })

  depends_on = [google_project_service.compute]
}

resource "google_compute_instance" "worker" {
  for_each = local.workers

  name         = "${var.name_prefix}-${each.key}"
  zone         = each.value.zone
  machine_type = var.machine_type

  allow_stopping_for_update = true
  can_ip_forward            = false
  deletion_protection       = false

  labels = merge(local.common_labels, {
    worker = each.key
  })
  tags = ["${var.name_prefix}-worker"]

  boot_disk {
    auto_delete = true

    initialize_params {
      image = "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64"
      size  = var.boot_disk_size_gb
      type  = "pd-balanced"
      labels = merge(local.common_labels, {
        worker  = each.key
        purpose = "worker-boot"
      })
    }
  }

  attached_disk {
    source      = google_compute_disk.audit_data[each.key].id
    device_name = "audit-data"
    mode        = "READ_WRITE"
  }

  network_interface {
    subnetwork = google_compute_subnetwork.workers.id

    # An ephemeral address is the least expensive way to give a short-lived
    # worker outbound package/repository access. No firewall permits ingress.
    access_config {
      network_tier = "PREMIUM"
    }
  }

  scheduling {
    automatic_restart           = false
    on_host_maintenance         = "TERMINATE"
    preemptible                 = true
    provisioning_model          = "SPOT"
    instance_termination_action = "STOP"
  }

  service_account {
    email  = google_service_account.worker[each.key].email
    scopes = ["cloud-platform"]
  }

  metadata = {
    block-project-ssh-keys   = "TRUE"
    disable-legacy-endpoints = "TRUE"
    enable-oslogin           = "TRUE"
  }

  metadata_startup_script = templatefile("${path.module}/startup.sh.tftpl", {
    worker_name = each.key
  })

  shielded_instance_config {
    enable_integrity_monitoring = true
    enable_secure_boot          = true
    enable_vtpm                 = true
  }

  lifecycle {
    precondition {
      condition     = startswith(each.value.zone, "${var.region}-")
      error_message = "Every entry in worker_zones must belong to region ${var.region}."
    }
  }

  depends_on = [google_project_service.compute]
}
