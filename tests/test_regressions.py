import argparse
import contextlib
import copy
from datetime import date
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import boto3
from botocore.exceptions import ClientError, ConnectTimeoutError
from botocore.stub import Stubber
from openpyxl import Workbook, load_workbook

import aws_common as common
import runner
from checks import check_ec2, check_exposure, check_iam, check_lambda, check_report, check_s3
from checks.report_severity import infer_check_code, severity_for
from kb.runtime_support import runtime_status


def denied(operation="Test"):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "Denied for test"}}, operation)


class CommonTests(unittest.TestCase):
    def setUp(self):
        self.session = boto3.Session(aws_access_key_id="test", aws_secret_access_key="test", region_name="us-east-1")

    def test_paginated_requests_record_every_page_with_canonical_api_names(self):
        trace = []
        client = common.get_traced_client(self.session, "ec2", trace, "test", "us-east-1")
        with Stubber(client._client) as stub:
            stub.add_response("describe_instances", {"Reservations": [], "NextToken": "next"}, {})
            stub.add_response("describe_instances", {"Reservations": []}, {"NextToken": "next"})
            self.assertEqual(len(list(client.get_paginator("describe_instances").paginate())), 2)
        self.assertEqual([x["operation"] for x in trace], ["DescribeInstances", "DescribeInstances"])

    def test_paginated_errors_are_traced_and_propagate(self):
        trace = []
        client = common.get_traced_client(self.session, "ec2", trace)
        with Stubber(client._client) as stub:
            stub.add_client_error("describe_instances", service_error_code="UnauthorizedOperation")
            with self.assertRaises(ClientError):
                list(client.get_paginator("describe_instances").paginate())
        self.assertIn("ERROR", trace[0]["cli_response"])

    def test_secret_values_are_redacted_without_mutating_the_api_response(self):
        response = {"Environment": {"Variables": {"PASSWORD": "test-password", "MODE": "private-value"}},
                    "UserData": {"Value": "base64-secret"}, "Credentials": {"SecretAccessKey": "secret"},
                    "Code": {"Location": "https://example.invalid/?X-Amz-Signature=signed"}}
        original = copy.deepcopy(response)
        trace = []
        common.push_trace(trace, "lambda", "GetFunction", "aws lambda get-function", response)
        serialized = json.dumps(trace)
        for secret in ("test-password", "private-value", "base64-secret", 'Signature=signed'):
            self.assertNotIn(secret, serialized)
        self.assertEqual(response, original)

    def test_artifact_identity_includes_account_region_profile_and_full_target(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(common, "RAW_DIR", Path(temp)):
            def save(account, region, profile="test", target="worker"):
                return common._save_record("Lambda", target, {"Meta": {
                    "AccountId": account, "Region": region, "Profile": profile}})
            paths = [save("111111111111", "eu-west-1"), save("111111111111", "us-east-1"),
                     save("222222222222", "eu-west-1"), save("111111111111", "eu-west-1", "other"),
                     save("111111111111", "eu-west-1", target="a/b"),
                     save("111111111111", "eu-west-1", target="a-b")]
            self.assertEqual(len(set(paths)), 6)
            self.assertEqual(save("111111111111", "eu-west-1"), paths[0])
            self.assertEqual(len(list(Path(temp).glob("*.json"))), 6)

    def test_unknown_account_never_overwrites_an_earlier_run(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(common, "RAW_DIR", Path(temp)):
            self.assertNotEqual(common._save_record("IAM", "account", {}), common._save_record("IAM", "account", {}))

    def test_api_errors_hidden_by_a_module_still_surface_in_report_data(self):
        trace = [{"service": "iam", "operation": "ListRoles", "error": True,
                  "error_code": "AccessDenied", "cli_response": "ERROR: denied"}]
        result = ({"Service": "IAM", "Target": "account", "AccountId": "111111111111"},
                  [{"Check": "IAM-010 Policies", "StatusPlain": "NA"}], {"api_trace": trace})
        with tempfile.TemporaryDirectory() as temp, patch.object(common, "RAW_DIR", Path(temp)), contextlib.redirect_stdout(io.StringIO()):
            saved = json.loads(common.run_check(lambda args: result, None).read_text(encoding="utf-8"))
        self.assertFalse(saved["Meta"]["Complete"])
        self.assertEqual(saved["FailedFindings"][0]["StatusPlain"], "UNKNOWN")

    def test_expected_missing_configuration_is_not_a_coverage_failure(self):
        trace = [{"service": "lambda", "operation": "GetFunctionUrlConfig", "error": True,
                  "error_code": "ResourceNotFoundException"}]
        result = ({"Service": "Lambda", "Target": "fn", "AccountId": "111111111111"},
                  [{"Check": "LAMBDA-001 Function URL", "StatusPlain": "OK"}], {"api_trace": trace})
        with tempfile.TemporaryDirectory() as temp, patch.object(common, "RAW_DIR", Path(temp)), contextlib.redirect_stdout(io.StringIO()):
            saved = json.loads(common.run_check(lambda args: result, None).read_text(encoding="utf-8"))
        self.assertTrue(saved["Meta"]["Complete"])
        self.assertEqual(saved["FailedFindings"], [])

    def test_run_check_preserves_unknown_and_redacts_saved_trace(self):
        trace = [{"cli_response": json.dumps({"Environment": {"Variables": {"PASSWORD": "raw-secret"}}})}]
        result = ({"Service": "IAM", "Target": "account", "AccountId": "111111111111"},
                  [{"Check": "IAM-999 Test", "StatusPlain": "UNKNOWN"}], {"api_trace": trace, "coverage": "partial"})
        with tempfile.TemporaryDirectory() as temp, patch.object(common, "RAW_DIR", Path(temp)), contextlib.redirect_stdout(io.StringIO()):
            path = common.run_check(lambda args: result, None)
            saved = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(saved["FailedFindings"][0]["StatusPlain"], "UNKNOWN")
        self.assertEqual(saved["Aux"]["coverage"], "partial")
        self.assertNotIn("raw-secret", json.dumps(saved))


class ExposureTests(unittest.TestCase):
    def test_all_timeouts_produce_incomplete_coverage_not_ok(self):
        session = Mock()
        session.get_available_regions.return_value = ["us-east-1"]
        with patch.object(check_exposure, "get_session", return_value=session), \
             patch.object(check_exposure, "get_account_id", return_value="111111111111"), \
             patch.object(check_exposure, "get_traced_client", side_effect=ConnectTimeoutError(endpoint_url="https://example.invalid")):
            meta, findings, _ = check_exposure.analyze(argparse.Namespace(profile="test", region="all"))
        self.assertFalse(meta["Complete"])
        self.assertTrue(findings)
        self.assertTrue(all(f["StatusPlain"] == "UNKNOWN" for f in findings))

    def test_unknown_region_is_rejected(self):
        session = Mock()
        session.get_available_regions.return_value = ["us-east-1"]
        with patch.object(check_exposure, "get_session", return_value=session), \
             patch.object(check_exposure, "get_account_id", return_value=None), self.assertRaises(ValueError):
            check_exposure.analyze(argparse.Namespace(profile="test", region="typo"))

    def test_expected_missing_s3_configuration_does_not_hide_access_denied(self):
        client = Mock()
        client.list_buckets.return_value = {"Buckets": [{"Name": "test-bucket"}]}
        client.get_bucket_policy_status.side_effect = ClientError({"Error": {"Code": "NoSuchBucketPolicy"}}, "GetBucketPolicyStatus")
        client.get_bucket_website.side_effect = denied()
        client.get_public_access_block.return_value = {}
        findings = []
        with patch.object(check_exposure, "get_traced_client", return_value=client):
            check_exposure.discover_s3(Mock(), [], findings)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["StatusPlain"], "UNKNOWN")

    def test_apprunner_uses_network_configuration_ingress(self):
        client = Mock()
        client.list_services.return_value = {"ServiceSummaryList": [{"ServiceArn": "arn:test"}]}
        client.describe_service.return_value = {"Service": {"ServiceName": "test", "NetworkConfiguration": {
            "IngressConfiguration": {"IsPubliclyAccessible": True}}}}
        findings = []
        with patch.object(check_exposure, "get_traced_client", return_value=client):
            check_exposure.discover_apprunner(Mock(), [], "us-east-1", findings)
        self.assertTrue(any(f["Check"].startswith("EXPO-APP ") for f in findings))

    def test_msk_recognizes_public_bootstrap_broker_fields(self):
        client = Mock()
        client.get_paginator.return_value.paginate.return_value = [{"ClusterInfoList": [{"ClusterArn": "arn:test"}]}]
        client.get_bootstrap_brokers.return_value = {"BootstrapBrokerStringPublicSaslIam": "broker:9198"}
        findings = []
        with patch.object(check_exposure, "get_traced_client", return_value=client):
            check_exposure.discover_msk(Mock(), [], "us-east-1", findings)
        self.assertTrue(any(f["Check"].startswith("EXPO-MSK ") for f in findings))


class LambdaTests(unittest.TestCase):
    def analyze(self, cfg=None, error=None):
        cfg = cfg or {"Runtime": "python3.12", "PackageType": "Zip", "Environment": {"Variables": {"PASSWORD": "test-secret"}},
                      "Layers": [{"Arn": "arn:aws:lambda:us-east-1:123456789012:layer:shared:1"}]}
        client = Mock()
        client.get_function_configuration.return_value = cfg
        client.get_function_url_config.return_value = {"AuthType": "AWS_IAM"}
        client.get_policy.return_value = {"Policy": '{"Statement": []}'}
        if error:
            client.get_function_url_config.side_effect = error
            client.get_policy.side_effect = error
        client.get_function_event_invoke_config.return_value = {"MaximumRetryAttempts": 2}
        client.get_function_concurrency.return_value = {"ReservedConcurrentExecutions": 1}
        client.get_function_code_signing_config.return_value = {"CodeSigningConfigArn": "arn:test:signed"}
        client.get_layer_version_policy.return_value = {"Policy": '{"Statement": [{"Effect": "Allow", "Principal": "*"}]}'}
        logs = Mock()
        logs.describe_log_groups.return_value = {"logGroups": []}
        with patch.object(check_lambda, "get_session"), patch.object(check_lambda, "get_account_id", return_value="111111111111"), \
             patch.object(check_lambda, "get_traced_client", side_effect=lambda s, svc, *a: logs if svc == "logs" else client):
            _, findings, _ = check_lambda.analyze(argparse.Namespace(profile="test", region="us-east-1", function_name="worker"))
        return {f["Check"].split()[0]: f for f in findings}, client

    def test_access_denied_does_not_pass_function_url_or_policy_checks(self):
        findings, _ = self.analyze(error=denied())
        self.assertEqual(findings["LAMBDA-001"]["StatusPlain"], "UNKNOWN")
        self.assertEqual(findings["LAMBDA-002"]["StatusPlain"], "UNKNOWN")

    def test_missing_configuration_is_distinct_from_access_denied(self):
        findings, _ = self.analyze(error=ClientError({"Error": {"Code": "ResourceNotFoundException"}}, "GetPolicy"))
        self.assertEqual(findings["LAMBDA-001"]["StatusPlain"], "OK")
        self.assertEqual(findings["LAMBDA-002"]["StatusPlain"], "OK")

    def test_environment_secret_names_are_detected_without_disclosing_values(self):
        findings, _ = self.analyze()
        self.assertEqual(findings["LAMBDA-005"]["StatusPlain"], "WARN")
        self.assertNotIn("test-secret", json.dumps(findings))

    def test_layer_arn_is_parsed_and_queried_with_its_account(self):
        findings, client = self.analyze()
        client.get_layer_version_policy.assert_called_once_with(
            LayerName="arn:aws:lambda:us-east-1:123456789012:layer:shared", VersionNumber=1)
        self.assertEqual(findings["LAMBDA-015"]["StatusPlain"], "WARN")

    def test_code_signing_uses_the_dedicated_api(self):
        findings, client = self.analyze()
        client.get_function_code_signing_config.assert_called_once_with(FunctionName="worker")
        self.assertEqual(findings["LAMBDA-014"]["StatusPlain"], "OK")
        client.get_function.assert_not_called()

    def test_container_runtime_and_code_signing_are_not_applicable(self):
        findings, client = self.analyze({"PackageType": "Image"})
        self.assertEqual(findings["LAMBDA-012"]["StatusPlain"], "NA")
        self.assertEqual(findings["LAMBDA-014"]["StatusPlain"], "NA")
        client.get_function_code_signing_config.assert_not_called()

    def test_runtime_lifecycle_uses_dates_and_unknown_does_not_pass(self):
        self.assertEqual(runtime_status("nodejs18.x", date(2026, 12, 8))[0], "WARN")
        self.assertEqual(runtime_status("python3.12", date(2026, 12, 8))[0], "OK")
        self.assertEqual(runtime_status("unknown-next-runtime")[0], "UNKNOWN")
        self.assertEqual(runtime_status("nodejs22.x", date(2027, 4, 30))[0], "WARN")


class EC2Tests(unittest.TestCase):
    def analyze(self, counters):
        client = Mock()
        client.describe_instances.return_value = {"Reservations": [{"Instances": [{"InstanceId": "i-test", "SecurityGroups": [{"GroupId": "sg-test"}]}]}]}
        client.describe_security_groups.side_effect = denied()
        client.describe_instance_attribute.return_value = {}
        client.get_ebs_encryption_by_default.return_value = {"EbsEncryptionByDefault": True}
        ssm = Mock()
        ssm.get_paginator.return_value.paginate.return_value = []
        ssm.describe_instance_patch_states.return_value = {"InstancePatchStates": [counters]}
        sts = Mock()
        sts.get_caller_identity.return_value = {"Account": "111111111111"}
        clients = {"ec2": client, "ssm": ssm, "sts": sts, "iam": Mock()}
        with patch.object(check_ec2, "get_session"), \
             patch.object(check_ec2, "get_traced_client", side_effect=lambda s, svc, *a: clients[svc]):
            _, findings, _ = check_ec2.analyze(argparse.Namespace(profile="test", region="us-east-1", instance_id="i-test"))
        return {f["Check"].split()[0]: f for f in findings}

    def test_security_group_read_failure_is_unknown(self):
        findings = self.analyze({"MissingCount": 0})
        for code in ("EC2-002", "EC2-003", "EC2-004"):
            self.assertEqual(findings[code]["StatusPlain"], "UNKNOWN")

    def test_real_ssm_noncompliance_counters_do_not_pass(self):
        findings = self.analyze({"CriticalNonCompliantCount": 7, "MissingCount": 7})
        self.assertEqual(findings["EC2-041"]["StatusPlain"], "WARN")

    def test_empty_patch_state_does_not_pass(self):
        self.assertEqual(self.analyze({})["EC2-041"]["StatusPlain"], "UNKNOWN")

    def test_zero_patch_counters_pass(self):
        self.assertEqual(self.analyze({"MissingCount": 0, "FailedCount": 0})["EC2-041"]["StatusPlain"], "OK")


class IAMTests(unittest.TestCase):
    def analyze(self, failed_operation):
        client = Mock()
        client.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
        client.get_account_password_policy.return_value = {"PasswordPolicy": {}}
        client.list_mfa_devices.return_value = {"MFADevices": [{"SerialNumber": "mfa"}]}
        client.list_access_keys.return_value = {"AccessKeyMetadata": []}
        client.list_user_policies.return_value = {"PolicyNames": []}
        def paginator(operation):
            pager = Mock()
            if operation == failed_operation:
                pager.paginate.side_effect = denied(operation)
            else:
                pager.paginate.return_value = [{"Users": [{"UserName": "test"}], "Groups": [], "Roles": [], "AttachedPolicies": []}]
            return pager
        client.get_paginator.side_effect = paginator
        sts = Mock()
        sts.get_caller_identity.return_value = {"Account": "111111111111"}
        with patch.object(check_iam, "get_session"), patch.object(check_iam, "get_traced_client", side_effect=lambda s, svc, *a: sts if svc == "sts" else client):
            _, findings, _ = check_iam.analyze(argparse.Namespace(profile="test", region=None, stale_days=90))
        return {f["Check"].split()[0]: f for f in findings}

    def test_denied_user_inventory_does_not_pass_dependent_checks(self):
        findings = self.analyze("list_users")
        for code in ("IAM-003", "IAM-004", "IAM-010", "IAM-011", "IAM-012", "IAM-013"):
            self.assertEqual(findings[code]["StatusPlain"], "UNKNOWN")

    def test_denied_role_inventory_does_not_pass_policy_checks(self):
        findings = self.analyze("list_roles")
        for code in ("IAM-010", "IAM-011", "IAM-012"):
            self.assertEqual(findings[code]["StatusPlain"], "UNKNOWN")

    def test_denied_policy_read_does_not_appear_as_an_empty_policy_list(self):
        findings = self.analyze("list_attached_user_policies")
        self.assertEqual(findings["IAM-010"]["StatusPlain"], "UNKNOWN")
        self.assertEqual(findings["IAM-011"]["StatusPlain"], "UNKNOWN")


class S3Tests(unittest.TestCase):
    def test_network_timeouts_do_not_abort_the_bucket_check(self):
        class UnavailableClient:
            def __getattr__(self, name):
                def unavailable(**kwargs):
                    raise ConnectTimeoutError(endpoint_url="https://example.invalid")
                return unavailable
        session = Mock()
        session.region_name = "us-east-1"
        with patch.object(check_s3, "get_session", return_value=session), \
             patch.object(check_s3, "get_traced_client", return_value=UnavailableClient()):
            _, findings, _ = check_s3.analyze(argparse.Namespace(bucket="test", profile="test", region=None, sample_prefix=None))
        self.assertTrue(any(f["StatusPlain"] == "UNKNOWN" for f in findings))
        self.assertFalse(any(f["StatusPlain"] == "OK" for f in findings))


class PolicyTests(unittest.TestCase):
    def tls(self, **overrides):
        statement = {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                     "Resource": ["arn:aws:s3:::example", "arn:aws:s3:::example/*"],
                     "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
        statement.update(overrides)
        return check_s3._policy_has_tls_enforce({"Statement": [statement]}, "arn:aws:s3:::example")

    def test_tls_requires_all_actions_principals_and_resource_scopes(self):
        self.assertTrue(self.tls())
        self.assertTrue(self.tls(Condition={"Bool": {"aws:SecureTransport": False}}))
        self.assertFalse(self.tls(Action="s3:DeleteObject"))
        self.assertFalse(self.tls(Resource="arn:aws:s3:::example-other/*"))
        self.assertFalse(self.tls(Resource="arn:aws:s3:::example/prefix/*"))
        self.assertFalse(self.tls(Principal={"AWS": "arn:aws:iam::111111111111:root"}))

    def test_deny_wildcards_are_not_permission_grants(self):
        statement = {"Effect": "Deny", "Action": "*", "Resource": "*"}
        for module in (check_iam, check_lambda):
            self.assertFalse(module.action_contains_wildcard(statement))
            self.assertFalse(module.resource_contains_wildcard(statement))

    def test_kms_guard_for_a_single_prefix_does_not_cover_the_bucket(self):
        statement = {"Effect": "Deny", "Principal": "*", "Action": "s3:PutObject",
                     "Resource": "arn:aws:s3:::example/private/*", "Condition": {
                         "StringNotEquals": {"s3:x-amz-server-side-encryption": "aws:kms"}}}
        self.assertFalse(check_s3._policy_requires_kms_on_put({"Statement": [statement]}, "arn:aws:s3:::example"))
        statement["Resource"] = "arn:aws:s3:::example/*"
        self.assertTrue(check_s3._policy_requires_kms_on_put({"Statement": [statement]}, "arn:aws:s3:::example"))


class ReportTests(unittest.TestCase):
    def test_s3_codes_use_the_configured_severity(self):
        self.assertEqual(infer_check_code("S3-017 Public policy"), "S3-017")
        self.assertEqual(severity_for("S3-017", {"StatusPlain": "BAD"}), "High")
        self.assertEqual(severity_for("IAM-999", {"StatusPlain": "UNKNOWN"}), "Unknown")

    def test_trace_filter_is_case_insensitive_and_supports_api_patterns(self):
        wanted = {"service": "iam", "operation": "GetRolePolicy"}
        other = {"service": "sts", "operation": "GetCallerIdentity"}
        self.assertEqual(check_report.filter_trace_by_api("API: iam:Get*Policy", [wanted, other]), [wanted])
        self.assertEqual(check_report.filter_trace_by_api("API: s3:GetBucketPolicy", [other]), [])
        self.assertEqual(check_report.filter_trace_by_api("API: N/A", [other]), [])

    def test_excel_preserves_unknown_escapes_formulas_and_redacts_legacy_traces(self):
        wb = Workbook()
        wb.remove(wb.active)
        document = {"Meta": {"Target": "worker", "AccountId": "111111111111"},
                    "Findings": [{"Check": "LAMBDA-005 Secrets\nAPI: lambda:GetFunctionConfiguration", "StatusPlain": "UNKNOWN",
                                  "Details": '=HYPERLINK("https://example.invalid","test")'}],
                    "api_trace": [{"service": "lambda", "operation": "GetFunctionConfiguration", "cli_response": json.dumps({
                        "Environment": {"Variables": {"PASSWORD": "legacy-secret"}}})}]}
        check_report.build_sheet(wb, "Lambda", [("synthetic", document)])
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "report.xlsx"
            wb.save(path)
            loaded = load_workbook(path)
            self.assertEqual(loaded["Lambda"]["F2"].value, "Unknown")
            self.assertEqual(loaded["Lambda"]["G2"].data_type, "s")
            self.assertNotIn("legacy-secret", loaded["Lambda"]["J2"].value)
            self.assertEqual(loaded["Lambda"]["K2"].value, "111111111111")
            loaded.close()

    def test_corrupt_json_becomes_a_coverage_finding(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "broken.json"
            path.write_text("{broken", encoding="utf-8")
            with patch.object(check_report.glob, "glob", return_value=[str(path)]):
                records = check_report.load_json_files()
        self.assertEqual(records[0][1]["Findings"][0]["StatusPlain"], "UNKNOWN")

    def test_empty_report_does_not_claim_a_passed_audit(self):
        wb = Workbook()
        check_report.build_summary_sheet(wb, "No source data")
        self.assertEqual(wb["Summary"]["A2"].value, "Unknown")

    def test_empty_service_artifact_does_not_claim_a_passed_audit(self):
        wb = Workbook()
        check_report.build_sheet(wb, "IAM", [("empty", {"Meta": {"Service": "IAM"}, "Findings": []})])
        self.assertEqual(wb["IAM"]["F2"].value, "Unknown")


class EntryPointTests(unittest.TestCase):
    def test_help_and_repl_work_without_aws_credentials(self):
        root = Path(__file__).resolve().parents[1]
        env = {**os.environ, "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
               "AWS_EC2_METADATA_DISABLED": "true", "PYTHONUTF8": "1"}
        for script in sorted((root / "checks").glob("check_*.py")):
            with self.subTest(script=script.name):
                result = subprocess.run([sys.executable, str(script), "--help"], capture_output=True, env=env, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
        result = subprocess.run([sys.executable, str(root / "runner.py")], input=b"show modules\nquit\n", capture_output=True, env=env, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr.decode())

    def test_runall_discovery_uses_the_timeout_config(self):
        shell = runner.Shell()
        session = Mock()
        session.get_available_regions.return_value = ["us-east-1"]
        client = Mock()
        client.get_paginator.return_value.paginate.return_value = []
        with patch.object(runner, "get_session", return_value=session), \
             patch.object(runner, "get_traced_client", return_value=client) as traced, contextlib.redirect_stdout(io.StringIO()):
            shell._runall_ec2()
        traced.assert_called_once_with(session, "ec2", [], None, "us-east-1")

    def test_runall_discovery_failure_is_saved_for_the_report(self):
        shell = runner.Shell()
        session = Mock()
        session.get_available_regions.return_value = ["us-east-1"]
        with tempfile.TemporaryDirectory() as temp, patch.object(common, "RAW_DIR", Path(temp)), \
             patch.object(runner, "get_session", return_value=session), \
             patch.object(runner, "get_traced_client", side_effect=denied()), contextlib.redirect_stdout(io.StringIO()):
            shell._runall_ec2()
            records = [json.loads(p.read_text(encoding="utf-8")) for p in Path(temp).glob("*.json")]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["Meta"]["Service"], "Coverage")
        self.assertEqual(records[0]["Findings"][0]["StatusPlain"], "UNKNOWN")


if __name__ == "__main__":
    unittest.main()
