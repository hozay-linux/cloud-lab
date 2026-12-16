import boto3

REGION = "us-east-2"
SENSITIVE_PORTS = {22: "SSH", 3389: "RDP"}

def audit_ec2_instances(ec2):
    print("\n--- [1/2] Checking Running EC2 Instances ---")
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
    print("\n--- [2/2] Auditing Security Group Firewall Rules ---")
    sgs = ec2.describe_security_groups()["SecurityGroups"]
    findings = 0

    for sg in sgs:
        sg_name = sg["GroupName"]
        sg_id = sg["GroupId"]
        for rule in sg.get("IpPermissions", []):
            from_p = rule.get("FromPort")
            to_p = rule.get("ToPort")
            if from_p is None or to_p is None:
                continue

            for ip_range in rule.get("IpRanges", []):
                if ip_range.get("CidrIp") == "0.0.0.0/0":
                    for port, service in SENSITIVE_PORTS.items():
                        if from_p <= port <= to_p:
                            print(
                                f"[HIGH RISK] SG '{sg_name}' ({sg_id}) exposes {service} "
                                f"(port {port}) to 0.0.0.0/0!"
                            )
                            findings += 1

    if findings == 0:
        print("[OK] No Security Groups expose SSH/RDP to the public internet.")

if __name__ == "__main__":
    ec2_client = boto3.client("ec2", region_name=REGION)
    audit_ec2_instances(ec2_client)
    audit_security_groups(ec2_client)
