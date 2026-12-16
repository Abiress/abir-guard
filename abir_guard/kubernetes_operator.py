"""Kubernetes operator utilities for Abir-Guard deployment patterns.

This module provides manifest builders for sidecar injection, rotation jobs,
and Helm value templates used in cloud-native deployment workflows.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple

_DNS_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_CRON_RE = re.compile(r"^\S+(?:\s+\S+){4}$")


def _split_image_ref(image: str) -> Tuple[str, str]:
    if not isinstance(image, str) or not image.strip():
        raise ValueError("Container image must be a non-empty string")
    ref = image.strip()
    if "@" in ref:
        repo, digest = ref.split("@", 1)
        return repo, digest
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        return ref[:last_colon], ref[last_colon + 1 :]
    return ref, "4.3.3"


def _hardened_security_context() -> Dict:
    return {
        "runAsNonRoot": True,
        "allowPrivilegeEscalation": False,
        "readOnlyRootFilesystem": True,
        "capabilities": {"drop": ["ALL"]},
        "seccompProfile": {"type": "RuntimeDefault"},
    }


@dataclass
class SidecarConfig:
    image: str = "ghcr.io/abiress/abir-guard:4.3.3"
    container_name: str = "abir-guard-sidecar"
    port: int = 9090
    cpu_request: str = "100m"
    memory_request: str = "128Mi"
    cpu_limit: str = "500m"
    memory_limit: str = "512Mi"


@dataclass
class RotationPolicy:
    schedule: str = "*/30 * * * *"
    max_keys_per_run: int = 100


class KubernetesOperator:
    """Build hardened Kubernetes resources for enterprise operations."""

    @staticmethod
    def build_sidecar_container(config: SidecarConfig) -> Dict:
        if (
            isinstance(config.port, bool)
            or not isinstance(config.port, int)
            or not (1 <= config.port <= 65535)
        ):
            raise ValueError("Sidecar port must be in 1..65535")
        _split_image_ref(config.image)
        return {
            "name": config.container_name,
            "image": config.image,
            "ports": [{"containerPort": config.port, "name": "mcp-http"}],
            "securityContext": _hardened_security_context(),
            "resources": {
                "requests": {
                    "cpu": config.cpu_request,
                    "memory": config.memory_request,
                },
                "limits": {
                    "cpu": config.cpu_limit,
                    "memory": config.memory_limit,
                },
            },
            "env": [
                {
                    "name": "ABIR_GUARD_API_KEY",
                    "valueFrom": {"secretKeyRef": {"name": "abir-guard-secrets", "key": "apiKey"}},
                }
            ],
        }

    @staticmethod
    def build_sidecar_injection_patch(config: SidecarConfig) -> List[Dict]:
        return [
            {
                "op": "add",
                "path": "/spec/template/spec/containers/-",
                "value": KubernetesOperator.build_sidecar_container(config),
            }
        ]

    @staticmethod
    def build_rotation_cronjob(namespace: str, policy: RotationPolicy, image: str) -> Dict:
        if not isinstance(namespace, str) or not _DNS_LABEL_RE.fullmatch(namespace):
            raise ValueError(f"Invalid Kubernetes namespace: {namespace!r}")
        if not isinstance(policy.schedule, str) or not _CRON_RE.fullmatch(policy.schedule.strip()):
            raise ValueError(f"Invalid cron schedule: {policy.schedule!r}")
        if isinstance(policy.max_keys_per_run, bool) or policy.max_keys_per_run <= 0:
            raise ValueError("max_keys_per_run must be a positive integer")
        _split_image_ref(image)
        return {
            "apiVersion": "batch/v1",
            "kind": "CronJob",
            "metadata": {"name": "abir-guard-rotation", "namespace": namespace},
            "spec": {
                "schedule": policy.schedule,
                "concurrencyPolicy": "Forbid",
                "jobTemplate": {
                    "spec": {
                        "activeDeadlineSeconds": 3600,
                        "template": {
                            "spec": {
                                "restartPolicy": "OnFailure",
                                "automountServiceAccountToken": False,
                                "containers": [
                                    {
                                        "name": "rotation",
                                        "image": image,
                                        "securityContext": _hardened_security_context(),
                                        "resources": {
                                            "requests": {"cpu": "100m", "memory": "128Mi"},
                                            "limits": {"cpu": "500m", "memory": "512Mi"},
                                        },
                                        "args": [
                                            "rotate",
                                            "--max-keys",
                                            str(policy.max_keys_per_run),
                                        ],
                                    }
                                ],
                            }
                        },
                    }
                },
            },
        }

    @staticmethod
    def build_helm_values(config: SidecarConfig, policy: RotationPolicy) -> Dict:
        if (
            isinstance(config.port, bool)
            or not isinstance(config.port, int)
            or not (1 <= config.port <= 65535)
        ):
            raise ValueError("Service port must be in 1..65535")
        repo, tag = _split_image_ref(config.image)
        return {
            "image": {"repository": repo, "tag": tag},
            "service": {"port": config.port},
            "securityContext": _hardened_security_context(),
            "resources": {
                "requests": {"cpu": config.cpu_request, "memory": config.memory_request},
                "limits": {"cpu": config.cpu_limit, "memory": config.memory_limit},
            },
            "rotation": {
                "enabled": True,
                "schedule": policy.schedule,
                "maxKeysPerRun": policy.max_keys_per_run,
            },
        }
