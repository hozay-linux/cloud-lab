import boto3
from botocore.exceptions import ClientError

REGION = "us-east-2"
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP"}


def audit_ec2_instances(ec2):
    print("\n--- [1/4] Checking Running EC2 Instances ---")
    response = ec2.describe_instances(
        Filters=[{"Name": "instance-state-name", "Values": ["running", "pending"]}]
    )
    running = []
    for reservation in response["Reservations"]:
        for inst in reservation["Instances"]:
            name = next(
                (t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"),
                "Unnamed",
            )
            running.append((inst["InstanceId"], inst["InstanceType"], name))

    if not running:
        print("[OK] 0 running instances found. Cost risk: $0.00.")
    else:
        for iid, itype, name in running:
            print(f"[ALERT] Running instance: {name} ({iid}) | Type: {itype}")


def audit_security_groups(ec2):
    print("\n--- [2/4] Auditing Security Group Firewall Rules ---")
    sgs = ec2.describe_security_groups()["SecurityGroups"]
    findings = 0

    for sg in sgs:
        sg_name = sg["GroupName"]
        sg_id = sg["GroupId"]
        for rule in sg.get("IpPermissions", []):
            from_p = rule.get("FromPort")
            to_p = rule.get("ToPort")
            if from_p is None or to_p is None:
                from_p = 0
                to_p = 65535

            for ip_range in rule.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    for port, service in SENSITIVE_PORTS.items():
                        if from_p <= port <= to_p:
                            print(
                                f"[HIGH RISK] SG '{sg_name}' ({sg_id}) exposes {service} "
                                f"(port {port}) to 0.0.0.0/0!"
                            )
                            findings += 1
                        
            for ip_range in rule.get("Ipv6Ranges", []):
                            if ip_range.get("CidrIpv6") == "::/0":
                                for port, service in SENSITIVE_PORTS.items():
                                    if from_p <= port <= to_p:
                                        print(
                                            f"[HIGH RISK] SG '{sg_name}' ({sg_id}) exposes {service} "
                                            f"(port {port}) to ::/0!"
                                        )
                                        findings += 1


    if findings == 0:
        print("[OK] No Security Groups expose SSH/RDP to the public internet.")


def audit_iam_mfa(iam):
    print("\n--- [3/4] Auditing IAM User MFA Compliance ---")
    users = iam.list_users()["Users"]
    findings = 0

    if not users:
        print("[OK] 0 IAM users found.")
        return

    for user in users:
        username = user["UserName"]
        has_console_access = None
        try:
            iam.get_login_profile(UserName=username)
            has_console_access = True
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "NoSuchEntity":
                has_console_access = False
            elif code == "AccessDenied":
                print(f"[INFO] Login profile check restricted by SCP for '{username}'.")
            else:
                raise

        try:
            mfa_devices = iam.list_mfa_devices(UserName=username)["MFADevices"]
            if has_console_access and not mfa_devices:
                print(f"[HIGH RISK] IAM user '{username}' has console login WITHOUT MFA!")
                findings += 1
            elif not mfa_devices:
                print(f"[WARN] IAM user '{username}' has no MFA device attached.")
                findings += 1
        except ClientError as e:
            print(f"[INFO] MFA device check restricted for '{username}': {e.response['Error']['Code']}")

    if findings == 0:
        print("[OK] All inspected IAM users comply with MFA policies.")


def audit_s3_buckets(s3):
    print("\n--- [4/4] Auditing S3 Bucket Public Access Controls ---")
    buckets = s3.list_buckets().get("Buckets", [])
    findings = 0

    if not buckets:
        print("[OK] 0 S3 buckets found in this account.")
        return

    for bucket in buckets:
        name = bucket["Name"]
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            all_blocked = all([
                pab.get("BlockPublicAcls", False),
                pab.get("IgnorePublicAcls", False),
                pab.get("BlockPublicPolicy", False),
                pab.get("RestrictPublicBuckets", False),
            ])
            if not all_blocked:
                print(f"[HIGH RISK] S3 bucket '{name}' does NOT block all public access!")
                findings += 1
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "NoSuchPublicAccessBlockConfiguration":
                print(f"[HIGH RISK] S3 bucket '{name}' has NO Public Access Block configured!")
                findings += 1
            else:
                print(f"[WARN] Could not inspect bucket '{name}': {code}")

    if findings == 0:
        print(f"[OK] All {len(buckets)} S3 bucket(s) enforce full Block Public Access.")


if __name__ == "__main__":
    ec2_client = boto3.client("ec2", region_name=REGION)
    iam_client = boto3.client("iam")
    s3_client = boto3.client("s3")

    audit_ec2_instances(ec2_client)
    audit_security_groups(ec2_client)
    audit_iam_mfa(iam_client)
    audit_s3_buckets(s3_client)
