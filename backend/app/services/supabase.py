import base64
import hashlib
import httpx
import json
import re
from urllib.parse import urlsplit
from datetime import UTC, datetime
from dataclasses import dataclass
from backend.app.config import get_settings


@dataclass(frozen=True)
class WebRiskQuota:
    allowed: bool
    plan: str
    daily_limit: int
    used_today: int
    remaining_today: int
    reason: str

@dataclass(frozen=True)
class WebRiskAuthorization:
    allowed: bool
    reason: str

@dataclass(frozen=True)
class ExternalThreatObservation:
    source_name: str
    source_url: str
    evidence_status: str


@dataclass(frozen=True)
class ModeratorContext:
    user_id: str
    role: str
    aal: str

class SupabaseRepository:
    def __init__(self) -> None:
        config = get_settings(); self.url = config.supabase_url; self.key = config.supabase_service_role_key
    @property
    def enabled(self) -> bool: return bool(self.url and self.key)
    @staticmethod
    def identifier_hash(value: str) -> str: return hashlib.sha256(value.strip().lower().encode()).hexdigest()
    @staticmethod
    def normalize_reported_identifier(entity_type: str, value: str) -> str:
        """Canonicalize equivalent Philippine payment/phone formatting before hashing."""
        clean = value.strip().casefold()
        if entity_type in {"gcash", "maya", "phone"}:
            digits = re.sub(r"\D", "", clean)
            if digits.startswith("63") and len(digits) == 12 and digits[2] == "9":
                return f"0{digits[2:]}"
            if len(digits) == 10 and digits.startswith("9"):
                return f"0{digits}"
            return digits or clean
        if entity_type == "bank":
            return re.sub(r"[\s-]", "", clean)
        if entity_type == "url":
            clean = SupabaseRepository.extract_reported_identifier("url", value).casefold()
            try:
                target = urlsplit(clean if "://" in clean else f"https://{clean}")
                host = (target.hostname or "").casefold()
                path = target.path.rstrip("/") or "/"
                return f"{host}{path}" + (f"?{target.query}" if target.query else "")
            except ValueError:
                return clean
        return re.sub(r"\s+", "", clean)
    @staticmethod
    def extract_reported_identifier(entity_type: str, value: str) -> str:
        """Extract one supported identifier when a member pastes the surrounding message."""
        clean = value.strip()
        if entity_type == "url":
            # Messages and screenshots often escape or defang a URL. Normalize
            # these common safe-copy forms before extracting the destination.
            clean = re.sub(r"(?i)\b(https?)\s*\\+\s*:\s*", r"\1:", clean)
            clean = re.sub(
                r"(?i)\b(hxxps?)\s*:\\s*//",
                lambda match: "https://" if match.group(1).casefold() == "hxxps" else "http://",
                clean,
            )
            clean = clean.replace("[.]", ".")
            match = re.search(r"(?i)(?:https?://|www\.)[^\s<>\"']+", clean)
            return match.group(0).rstrip(".,;:!?)]}”’") if match else clean
        if entity_type in {"gcash", "maya", "phone"}:
            match = re.search(r"(?<!\d)(?:0|\+?63[\s-]?)?9(?:[\s-]?\d){9}(?!\d)", clean)
            return match.group(0) if match else clean
        return clean
    @classmethod
    def reported_identifier_hashes(cls, entity_type: str, value: str) -> list[str]:
        # Keep the raw legacy hash during the transition; stored reports never expose raw values.
        canonical = cls.normalize_reported_identifier(entity_type, value)
        return list(dict.fromkeys([cls.identifier_hash(canonical), cls.identifier_hash(value)]))
    @staticmethod
    def matching_entity_types(entity_type: str) -> list[str]:
        # A Philippine mobile number may be reported as a phone, GCash, or Maya recipient.
        return ["gcash", "maya", "phone"] if entity_type in {"gcash", "maya", "phone"} else [entity_type]
    @staticmethod
    def public_reference(entity_type: str, value: str) -> str:
        """Create an inert, minimal reference for opted-in public listings."""
        clean = value.strip()
        if entity_type == "url":
            try:
                target = urlsplit(clean if "://" in clean else f"https://{clean}")
                host = target.hostname or "submitted URL"
                return f"{host.lower()}/…"
            except ValueError:
                return "Submitted URL (redacted preview)"
        return f"{entity_type.replace('_', ' ').title()} ending {clean[-4:]}"

    @staticmethod
    def url_pattern_host(value: str) -> str | None:
        """Extract a host for private pattern matching; never persist the raw URL."""
        try:
            submitted = SupabaseRepository.extract_reported_identifier("url", value)
            parsed = urlsplit(submitted if "://" in submitted else f"https://{submitted}")
            host = (parsed.hostname or "").casefold().rstrip(".")
            return host.encode("idna").decode("ascii") if host else None
        except (UnicodeError, ValueError):
            return None

    async def profile_display_name(self, user_id: str) -> str | None:
        if not self.enabled:
            return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(f"{self.url}/rest/v1/profiles", headers=headers, params={"select": "codename", "id": f"eq.{user_id}", "limit": "1"})
                response.raise_for_status()
                rows = response.json()
                name = str(rows[0].get("codename") or "").strip() if rows else ""
                return name[:80] or None
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return None

    async def public_contributors(self) -> list[dict]:
        if not self.enabled:
            return []
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        params = {
            "select": "id,public_contributor_name,public_reference,scam_type,incident_channel,created_at",
            "status": "eq.confirmed", "public_contributor_opt_in": "eq.true", "order": "created_at.desc", "limit": "50",
        }
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                response = await client.get(f"{self.url}/rest/v1/scam_reports", headers=headers, params=params)
                if not response.is_success:
                    return []
                return [
                    {"id": str(row["id"]), "contributor_name": row.get("public_contributor_name") or "Verified contributor", "reference": row.get("public_reference") or "Redacted report reference", "scam_type": row.get("scam_type") or "other", "incident_channel": row.get("incident_channel") or "other", "created_at": row["created_at"]}
                    for row in response.json()
                ]
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return []
    async def report_count(self, entity_type: str, value: str) -> int | None:
        if not self.enabled: return None
        value = self.extract_reported_identifier(entity_type, value)
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}", "Prefer": "count=exact"}
        types = self.matching_entity_types(entity_type)
        hashes = self.reported_identifier_hashes(entity_type, value)
        params = {
            "select": "id",
            "entity_type": f"in.({','.join(types)})" if len(types) > 1 else f"eq.{types[0]}",
            "entity_hash": f"in.({','.join(hashes)})" if len(hashes) > 1 else f"eq.{hashes[0]}",
            "status": "eq.confirmed",
        }
        async with httpx.AsyncClient(timeout=5) as client:
            response = await client.get(f"{self.url}/rest/v1/reported_entities", headers=headers, params=params); response.raise_for_status()
            return int(response.headers.get("content-range", "*/0").split("/")[-1])

    async def external_url_observation(self, canonical_url: str) -> ExternalThreatObservation | None:
        """Return a moderator-curated, expiring reported-source observation."""
        if not self.enabled:
            return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        params = {"select": "source_name,source_url,evidence_status", "canonical_url": f"eq.{canonical_url}", "evidence_status": "in.(reported,confirmed)", "expires_at": f"gt.{datetime.now(UTC).isoformat()}", "limit": "1"}
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(f"{self.url}/rest/v1/external_threat_observations", headers=headers, params=params)
                response.raise_for_status()
                rows = response.json()
                if not rows:
                    return None
                row = rows[0]
                return ExternalThreatObservation(source_name=str(row["source_name"]), source_url=str(row["source_url"]), evidence_status=str(row["evidence_status"]))
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return None

    async def confirmed_url_pattern(self, host: str) -> str | None:
        """Return a moderator-confirmed host behaviour pattern, never raw report data."""
        if not self.enabled or not host:
            return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        params = {
            "select": "pattern",
            "host_hash": f"eq.{self.identifier_hash(host)}",
            "status": "eq.confirmed",
            "limit": "1",
        }
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(f"{self.url}/rest/v1/report_url_patterns", headers=headers, params=params)
                response.raise_for_status()
                rows = response.json()
                return str(rows[0]["pattern"]) if rows else None
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return None

    async def user_id_from_access_token(self, access_token: str | None) -> str | None:
        if not self.enabled or not access_token:
            return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {access_token}"}
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(f"{self.url}/auth/v1/user", headers=headers)
                if response.status_code != 200:
                    return None
                return response.json().get("id")
        except httpx.HTTPError:
            return None

    @staticmethod
    def _token_aal(access_token: str) -> str:
        """Read AAL only after Supabase has authenticated the token."""
        try:
            segment = access_token.split(".")[1]
            payload = json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))
            return str(payload.get("aal", "aal1"))
        except (IndexError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
            return "aal1"

    async def moderator_context_from_access_token(self, access_token: str | None) -> ModeratorContext | None:
        user_id = await self.user_id_from_access_token(access_token)
        if not user_id or not self.enabled or not access_token:
            return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(f"{self.url}/rest/v1/profiles", headers=headers, params={"select": "role", "id": f"eq.{user_id}", "limit": "1"})
                response.raise_for_status()
                rows = response.json()
                if not rows or rows[0].get("role") not in ("moderator", "admin"):
                    return None
                return ModeratorContext(user_id=user_id, role=str(rows[0]["role"]), aal=self._token_aal(access_token))
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return None

    async def pending_moderation_reports(self) -> list[dict]:
        if not self.enabled:
            raise RuntimeError("Secure report storage is not configured.")
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.get(f"{self.url}/rest/v1/scam_reports", headers=headers, params={"select": "id,narrative,created_at,incident_at", "status": "eq.pending", "order": "created_at.asc", "limit": "50"})
                response.raise_for_status()
                reports = response.json()
                if not reports:
                    return []
                ids = ",".join(str(report["id"]) for report in reports)
                entity_response = await client.get(f"{self.url}/rest/v1/reported_entities", headers=headers, params={"select": "report_id,entity_type,entity_last4", "report_id": f"in.({ids})"})
                entity_response.raise_for_status()
                entities: dict[str, list[dict]] = {}
                for entity in entity_response.json():
                    entities.setdefault(str(entity["report_id"]), []).append({"entity_type": entity["entity_type"], "entity_last4": entity.get("entity_last4")})

                # Structured reporting is optional for backwards-compatible projects.
                structured: dict[str, dict] = {}
                structured_response = await client.get(f"{self.url}/rest/v1/scam_reports", headers=headers, params={"select": "id,scam_type,payment_provider,amount_range,incident_channel,redacted_evidence,duplicate_count,duplicate_of,privacy_notice_version,training_consent", "id": f"in.({ids})"})
                if structured_response.is_success:
                    structured = {str(row["id"]): row for row in structured_response.json()}

                # Local incident patterns are optional structured metadata. Keep
                # this separate so older Supabase projects can still load their
                # moderation queue before running the new migration.
                incident_patterns: dict[str, str] = {}
                incident_pattern_response = await client.get(f"{self.url}/rest/v1/scam_reports", headers=headers, params={"select": "id,incident_pattern", "id": f"in.({ids})"})
                if incident_pattern_response.is_success:
                    incident_patterns = {str(row["id"]): str(row.get("incident_pattern") or "none") for row in incident_pattern_response.json()}

                patterns: dict[str, str] = {}
                pattern_response = await client.get(f"{self.url}/rest/v1/report_url_patterns", headers=headers, params={"select": "report_id,pattern", "report_id": f"in.({ids})", "status": "eq.pending"})
                if pattern_response.is_success:
                    patterns = {str(row["report_id"]): str(row["pattern"]) for row in pattern_response.json()}

                training: dict[str, list[dict]] = {}
                training_response = await client.get(f"{self.url}/rest/v1/training_examples", headers=headers, params={"select": "id,report_id,text_redacted,status", "report_id": f"in.({ids})"})
                if training_response.is_success:
                    for example in training_response.json():
                        training.setdefault(str(example["report_id"]), []).append({"id": example["id"], "text_redacted": example["text_redacted"], "status": example["status"]})

                output = []
                for report in reports:
                    extra = structured.get(str(report["id"]), {})
                    output.append({
                        **report,
                        "scam_type": extra.get("scam_type", "other"), "payment_provider": extra.get("payment_provider", "not_applicable"),
                        "amount_range": extra.get("amount_range", "not_stated"), "incident_channel": extra.get("incident_channel", "other"),
                        "redacted_evidence": extra.get("redacted_evidence"), "duplicate_count": extra.get("duplicate_count", 0), "duplicate_of": extra.get("duplicate_of"),
                        "privacy_notice_version": extra.get("privacy_notice_version", "not recorded"), "training_consent": extra.get("training_consent", False),
                        "risk_pattern": patterns.get(str(report["id"]), incident_patterns.get(str(report["id"]), "none")),
                        "reported_entities": entities.get(str(report["id"]), []), "training_examples": training.get(str(report["id"]), []),
                    })
                return output
        except httpx.HTTPStatusError as error:
            raise RuntimeError("The moderation queue is temporarily unavailable.") from error
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            raise RuntimeError("The moderation queue is temporarily unavailable.")

    async def reports_for_user(self, user_id: str) -> list[dict]:
        """Return a reporter's own status records without exposing protected values."""
        if not self.enabled:
            raise RuntimeError("Secure report storage is not configured.")
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                response = await client.get(
                    f"{self.url}/rest/v1/scam_reports",
                    headers=headers,
                    params={
                        "select": "id,status,created_at,reviewed_at",
                        "reporter_id": f"eq.{user_id}",
                        "order": "created_at.desc",
                        "limit": "50",
                    },
                )
                response.raise_for_status()
                reports = response.json()
                if not reports:
                    return []

                ids = ",".join(str(report["id"]) for report in reports)
                entities_response = await client.get(
                    f"{self.url}/rest/v1/reported_entities",
                    headers=headers,
                    params={"select": "report_id,entity_type,entity_last4", "report_id": f"in.({ids})"},
                )
                entities_response.raise_for_status()
                entities: dict[str, list[dict]] = {}
                for entity in entities_response.json():
                    entities.setdefault(str(entity["report_id"]), []).append({
                        "entity_type": entity["entity_type"],
                        "entity_last4": entity.get("entity_last4"),
                    })

                structured: dict[str, dict] = {}
                structured_response = await client.get(
                    f"{self.url}/rest/v1/scam_reports",
                    headers=headers,
                    params={"select": "id,scam_type,payment_provider,incident_channel,public_contributor_opt_in", "id": f"in.({ids})"},
                )
                if structured_response.is_success:
                    structured = {str(row["id"]): row for row in structured_response.json()}

                incident_patterns: dict[str, str] = {}
                incident_pattern_response = await client.get(
                    f"{self.url}/rest/v1/scam_reports",
                    headers=headers,
                    params={"select": "id,incident_pattern", "id": f"in.({ids})"},
                )
                if incident_pattern_response.is_success:
                    incident_patterns = {str(row["id"]): str(row.get("incident_pattern") or "none") for row in incident_pattern_response.json()}

                return [{
                    **report,
                    "scam_type": structured.get(str(report["id"]), {}).get("scam_type", "other"),
                    "payment_provider": structured.get(str(report["id"]), {}).get("payment_provider", "not_applicable"),
                    "incident_channel": structured.get(str(report["id"]), {}).get("incident_channel", "other"),
                    "risk_pattern": incident_patterns.get(str(report["id"]), "none"),
                    "public_contributor_opt_in": structured.get(str(report["id"]), {}).get("public_contributor_opt_in", False),
                    "reported_entities": entities.get(str(report["id"]), []),
                } for report in reports]
        except httpx.HTTPStatusError as error:
            raise RuntimeError("Your report history is temporarily unavailable.") from error
        except (httpx.HTTPError, KeyError, TypeError, ValueError) as error:
            raise RuntimeError("Your report history is temporarily unavailable.") from error

    async def moderate_scam_report(self, report_id: str, moderator_id: str, status: str, reason: str) -> bool:
        if not self.enabled:
            raise RuntimeError("Secure report storage is not configured.")
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}", "Content-Type": "application/json", "Prefer": "return=representation"}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                reviewed = await client.patch(f"{self.url}/rest/v1/scam_reports?id=eq.{report_id}&status=eq.pending", headers=headers, json={"status": status, "reviewed_by": moderator_id, "reviewed_at": datetime.now(UTC).isoformat()})
                reviewed.raise_for_status()
                if not reviewed.json():
                    return False
                await client.patch(f"{self.url}/rest/v1/reported_entities?report_id=eq.{report_id}&status=eq.pending", headers={**headers, "Prefer": "return=minimal"}, json={"status": status})
                await client.patch(
                    f"{self.url}/rest/v1/report_url_patterns?report_id=eq.{report_id}&status=eq.pending",
                    headers={**headers, "Prefer": "return=minimal"},
                    json={"status": status, "confirmed_by": moderator_id if status == "confirmed" else None, "confirmed_at": datetime.now(UTC).isoformat() if status == "confirmed" else None},
                )
                await client.post(f"{self.url}/rest/v1/moderation_actions", headers={**headers, "Prefer": "return=minimal"}, json={"report_id": report_id, "moderator_id": moderator_id, "action": status, "reason": reason.strip() or None})
                await client.patch(f"{self.url}/rest/v1/training_examples?report_id=eq.{report_id}&status=eq.pending", headers={**headers, "Prefer": "return=minimal"}, json={"status": "approved" if status == "confirmed" else "rejected", "reviewed_by": moderator_id, "reviewed_at": datetime.now(UTC).isoformat()})
                await client.post(f"{self.url}/rest/v1/audit_logs", headers={**headers, "Prefer": "return=minimal"}, json={"actor_id": moderator_id, "action": "report_moderated", "resource_type": "scam_report", "resource_id": report_id, "metadata": {"status": status}})
                return True
        except httpx.HTTPStatusError as error:
            raise RuntimeError("The moderation decision could not be saved. Please try again.") from error
        except httpx.HTTPError as error:
            raise RuntimeError("The moderation decision could not be saved. Please try again.") from error

    async def submit_scam_report(self, user_id: str, report: dict) -> str:
        """Store a pending report with the service role after authenticating its owner.

        This deliberately uses only the original report tables first, so a report can
        be submitted even when an older Supabase project has not yet run optional
        structured-report migrations. The identifier is never stored in plain text.
        """
        if not self.enabled:
            raise RuntimeError("Secure report storage is not configured.")
        headers = {
            "apikey": self.key or "",
            "Authorization": f"Bearer {self.key or ''}",
            "Content-Type": "application/json",
            "Prefer": "return=representation",
        }
        report_payload = {
            "reporter_id": user_id,
            "narrative": report["narrative"].strip(),
            "incident_at": report.get("incident_at") or None,
        }
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                created = await client.post(f"{self.url}/rest/v1/scam_reports", headers=headers, json=report_payload)
                created.raise_for_status()
                rows = created.json()
                if not rows or not rows[0].get("id"):
                    raise RuntimeError("Secure report storage did not return a report ID.")
                report_id = str(rows[0]["id"])

                entity = {
                    "report_id": report_id,
                    "entity_type": report["entity_type"],
                    "entity_hash": self.identifier_hash(self.normalize_reported_identifier(report["entity_type"], report["entity_value"])),
                    "entity_last4": self.normalize_reported_identifier(report["entity_type"], report["entity_value"])[-4:],
                }
                entity_response = await client.post(f"{self.url}/rest/v1/reported_entities", headers=headers, json=entity)
                entity_response.raise_for_status()

                # A reporter may flag an unsolicited app download. The raw URL
                # is never stored here: only the URL host's one-way hash enters
                # the moderator-only pattern queue, and it cannot affect a scan
                # until the report itself is confirmed.
                if report.get("entity_type") == "url" and report.get("risk_pattern") == "unsolicited_app_download":
                    host = self.url_pattern_host(report["entity_value"])
                    if host:
                        await client.post(
                            f"{self.url}/rest/v1/report_url_patterns",
                            headers={**headers, "Prefer": "return=minimal"},
                            json={"report_id": report_id, "host_hash": self.identifier_hash(host), "pattern": "unsolicited_app_download"},
                        )

                # Enrich projects that have the structured-report migration. An
                # older project still keeps the safe, moderation-only core report.
                publish_contributor = bool(report.get("public_contributor_consent"))
                contributor_name = await self.profile_display_name(user_id) if publish_contributor else None
                structured = {
                    "scam_type": report["scam_type"],
                    "payment_provider": report["payment_provider"],
                    "amount_range": report["amount_range"],
                    "incident_channel": report["incident_channel"],
                    "redacted_evidence": report.get("redacted_evidence") or None,
                    "privacy_notice_version": report["privacy_notice_version"],
                    "training_consent": report["training_consent"],
                    "public_contributor_opt_in": publish_contributor,
                    "public_contributor_name": contributor_name,
                    "public_reference": self.public_reference(report["entity_type"], report["entity_value"]) if publish_contributor else None,
                }
                await client.patch(f"{self.url}/rest/v1/scam_reports?id=eq.{report_id}", headers={**headers, "Prefer": "return=minimal"}, json=structured)

                # This taxonomy helps moderators track local trends (for
                # example fake jobs or mule-account recruitment). It is not
                # public, does not expose an identifier, and does not influence
                # matching until the entire report has been confirmed.
                await client.patch(
                    f"{self.url}/rest/v1/scam_reports?id=eq.{report_id}",
                    headers={**headers, "Prefer": "return=minimal"},
                    json={"incident_pattern": report.get("risk_pattern", "none")},
                )

                # Consent is opt-in. If the training queue migration is present,
                # retain the separate redacted sample for moderator approval only.
                # A missing optional table must never prevent the scam report itself.
                if report.get("training_consent") and report.get("redacted_training_sample"):
                    await client.post(
                        f"{self.url}/rest/v1/training_examples",
                        headers={**headers, "Prefer": "return=minimal"},
                        json={
                            "report_id": report_id,
                            "reporter_id": user_id,
                            "text_redacted": report["redacted_training_sample"].strip(),
                            "label": 1,
                            "consent_version": report["privacy_notice_version"],
                        },
                    )

                # Audit logging exists in the base schema. It contains no raw
                # identifier, message, or evidence.
                await client.post(
                    f"{self.url}/rest/v1/audit_logs",
                    headers={**headers, "Prefer": "return=minimal"},
                    json={"actor_id": user_id, "action": "report_submitted", "resource_type": "scam_report", "resource_id": report_id, "metadata": {"entity_type": report["entity_type"], "training_consent": report["training_consent"]}},
                )
                return report_id
        except httpx.HTTPStatusError as error:
            status = error.response.status_code
            if status in (401, 403):
                raise RuntimeError("Secure report storage rejected this request. Check the Supabase service-role key on the API deployment.") from error
            raise RuntimeError("Secure report storage is temporarily unavailable. Please try again shortly.") from error
        except (httpx.HTTPError, ValueError, KeyError) as error:
            raise RuntimeError("Secure report storage is temporarily unavailable. Please try again shortly.") from error

    async def consume_web_risk_quota(self, user_id: str) -> WebRiskQuota | None:
        if not self.enabled:
            return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ""}"}
        payload = {"p_user_id": user_id, "p_free_monthly_budget": get_settings().free_web_risk_monthly_budget}
        try:
            async with httpx.AsyncClient(timeout=6) as client:
                response = await client.post(f"{self.url}/rest/v1/rpc/consume_web_risk_quota", headers=headers, json=payload)
                response.raise_for_status()
                row = response.json()
                row = row[0] if isinstance(row, list) else row
                return WebRiskQuota(
                    allowed=bool(row["allowed"]), plan=str(row["plan"]), daily_limit=int(row["daily_limit"]),
                    used_today=int(row["used_today"]), remaining_today=int(row["remaining_today"]), reason=str(row["reason"]),
                )
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return None

    async def authorize_web_risk_scan(self, user_id: str, url: str) -> WebRiskAuthorization | None:
        if not self.enabled:
            return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        payload = {"p_user_id": user_id, "p_url_hash": self.identifier_hash(url)}
        try:
            async with httpx.AsyncClient(timeout=6) as client:
                response = await client.post(f"{self.url}/rest/v1/rpc/authorize_web_risk_scan", headers=headers, json=payload)
                response.raise_for_status()
                row = response.json(); row = row[0] if isinstance(row, list) else row
                return WebRiskAuthorization(allowed=bool(row["allowed"]), reason=str(row["reason"]))
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return None

    async def published_alerts(self) -> list[dict] | None:
        if not self.enabled: return None
        headers = {"apikey": self.key or "", "Authorization": f"Bearer {self.key or ''}"}
        now = datetime.now(UTC).isoformat()
        params = {
            "select": "id,title,summary,severity,published_at,source_name,source_url,affected_platform,region,review_at,expires_at",
            "published": "eq.true", "status": "eq.verified", "review_at": f"gt.{now}", "expires_at": f"gt.{now}",
            "order": "published_at.desc", "limit": "20",
        }
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                response = await client.get(f"{self.url}/rest/v1/fraud_alerts", headers=headers, params=params); response.raise_for_status()
                return response.json()
        except httpx.HTTPError:
            # Never substitute unverified advisory content if the source is unavailable.
            return []
