variable "project_id" {
  description = "Google Cloud project in which to create the audit workers."
  type        = string

  validation {
    condition     = length(trimspace(var.project_id)) > 0
    error_message = "project_id must not be empty."
  }
}

variable "region" {
  description = "Region for the worker subnet. Every worker zone must belong to this region."
  type        = string
  default     = "us-central1"
}

variable "worker_zones" {
  description = "Zones across which workers are distributed in round-robin order."
  type        = list(string)
  default     = ["us-central1-a", "us-central1-b", "us-central1-c"]

  validation {
    condition     = length(var.worker_zones) > 0
    error_message = "worker_zones must contain at least one zone."
  }
}

variable "worker_count" {
  description = "Number of concurrent audit workers."
  type        = number
  default     = 5

  validation {
    condition     = var.worker_count >= 1 && var.worker_count <= 20 && floor(var.worker_count) == var.worker_count
    error_message = "worker_count must be a whole number between 1 and 20."
  }
}

variable "machine_type" {
  description = "Compute Engine machine type for each worker."
  type        = string
  default     = "c3d-highcpu-4"
}

variable "name_prefix" {
  description = "Short lowercase prefix used for all resources."
  type        = string
  default     = "audit-core"

  validation {
    condition     = can(regex("^[a-z]([-a-z0-9]{0,14}[a-z0-9])?$", var.name_prefix))
    error_message = "name_prefix must be 1-16 lowercase letters, numbers, or hyphens, beginning with a letter and ending with a letter or number."
  }
}

variable "subnet_cidr" {
  description = "RFC1918 CIDR assigned to the isolated worker subnet."
  type        = string
  default     = "10.42.0.0/24"

  validation {
    condition     = can(cidrhost(var.subnet_cidr, 0))
    error_message = "subnet_cidr must be valid CIDR notation."
  }
}

variable "boot_disk_size_gb" {
  description = "Boot disk size for the OS and installed audit toolchains."
  type        = number
  default     = 30

  validation {
    condition     = var.boot_disk_size_gb >= 20
    error_message = "boot_disk_size_gb must be at least 20 GB."
  }
}

variable "data_disk_size_gb" {
  description = "Persistent disk size for one target checkout and its audit artifacts."
  type        = number
  default     = 50

  validation {
    condition     = var.data_disk_size_gb >= 20
    error_message = "data_disk_size_gb must be at least 20 GB."
  }
}

variable "data_disk_type" {
  description = "Persistent disk type. pd-standard is the lowest-cost default for sequential audit artifacts."
  type        = string
  default     = "pd-standard"

  validation {
    condition     = contains(["pd-standard", "pd-balanced", "pd-ssd"], var.data_disk_type)
    error_message = "data_disk_type must be pd-standard, pd-balanced, or pd-ssd."
  }
}

variable "enable_iap_ssh" {
  description = "Permit SSH only through Google's IAP TCP-forwarding addresses."
  type        = bool
  default     = false
}

variable "labels" {
  description = "Additional labels applied to worker instances and disks."
  type        = map(string)
  default     = {}
}
