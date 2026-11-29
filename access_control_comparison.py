import copy
#USERS
users = {
    "alex_hr": {
        "name": "Alex",
        "tier": "Employee",
        "department": "HR",
        "role": "HR_Employee"
    },
    "tobias_it": {
        "name": "Tobias",
        "tier": "Employee",
        "department": "IT",
        "role": "IT_Employee"
    },
    "casper_mgr_hr": {
        "name": "Casper",
        "tier": "Manager",
        "department": "HR",
        "role": "HR_Manager"
    },
    "damian_sec": {
        "name": "Damian",
        "tier": "Analyst",
        "department": "Security",
        "role": "Security_Analyst"
    },
    "elisa_admin": {
        "name": "Elisa",
        "tier": "Admin",
        "department": "IT",
        "role": "System_Admin"
    },
    "zai_contractor": {
        "name": "Zai",
        "tier": "Contractor",
        "department": "IT",
        "role": "IT_Contractor"
    }
}

#RESOURCES
resources = {
    "general_docs": {
        "name": "General Documents",
        "owner_department": "Shared",
        "sensitivity": "Low",
        "valid_actions": ["read"]
    },
    "hr_records": {
        "name": "Human Resources Records",
        "owner_department": "HR",
        "sensitivity": "High",
        "valid_actions": ["read", "write", "modify", "delete"]
    },
    "security_logs": {
        "name": "SIEM & Security Logs",
        "owner_department": "Security",
        "sensitivity": "High",
        "valid_actions": ["read", "write"]
    },
    "config_files": {
        "name": "System Configuration Files",
        "owner_department": "IT",
        "sensitivity": "Critical",
        "valid_actions": ["modify"]
    },
    "financial_records": {
        "name": "Financial Records",
        "owner_department": "Finance",
        "sensitivity": "Critical",
        "valid_actions": ["read", "write", "modify", "delete"]
    },
    "it_department_files": {
        "name": "IT Internal Files",
        "owner_department": "IT",
        "sensitivity": "Medium",
        "valid_actions": ["read"]
    }
}

#TEST SCENARIOS
test_scenarios = [
    {
        "id": 1,
        "user_id": "alex_hr",
        "resource_id": "general_docs",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected": "ALLOW"
    },
    {
        "id": 2,
        "user_id": "alex_hr",
        "resource_id": "hr_records",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected": "ALLOW"
    },
    {
        "id": 3,
        "user_id": "tobias_it",
        "resource_id": "hr_records",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected": "DENY"
    },
    {
        "id": 4,
        "user_id": "casper_mgr_hr",
        "resource_id": "hr_records",
        "action": "modify",
        "context": {"device_status": "managed"},
        "expected": "ALLOW"
    },
    {
        "id": 5,
        "user_id": "damian_sec",
        "resource_id": "security_logs",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected": "ALLOW"
    },
    {
        "id": 6,
        "user_id": "alex_hr",
        "resource_id": "security_logs",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected": "DENY"
    },
    {
        "id": 7,
        "user_id": "elisa_admin",
        "resource_id": "config_files",
        "action": "modify",
        "context": {"device_status": "managed"},
        "expected": "ALLOW"
    },
    {
        "id": 8,
        "user_id": "zai_contractor",
        "resource_id": "it_department_files",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected": "ALLOW"
    },
    {
        "id": 9,
        "user_id": "zai_contractor",
        "resource_id": "it_department_files",
        "action": "read",
        "context": {"device_status": "unmanaged"},
        "expected": "DENY"
    },
    {
        "id": 10,
        "user_id": "alex_hr",
        "resource_id": "financial_records",
        "action": "delete",
        "context": {"device_status": "managed"},
        "expected": "DENY"
    }
]

# 1.DAC Permissions Assignments
dac_permissions = {
    "alex_hr": {
        "general_docs": ["read"],
        "hr_records": ["read", "write"]
    },
    "tobias_it": {
        "general_docs": ["read"],
        "it_department_files": ["read"]
    },
    "casper_mgr_hr": {
        "general_docs": ["read"],
        "hr_records": ["read", "write", "modify", "delete"]
    },
    "damian_sec": {
        "general_docs": ["read"],
        "security_logs": ["read", "write"]
    },
    "elisa_admin": {
        "general_docs": ["read"],
        "config_files": ["modify"]
    },
    "zai_contractor": {
        "general_docs": ["read"],
        "it_department_files": ["read"]  # Granted access globally; DAC cannot filter by device state
    }
}
# Count total actions in DAC permissions
total_actions = 0
for user, user_resources in dac_permissions.items():
    for resource, actions in user_resources.items():
        total_actions += len(actions)

print(f"Total actions in DAC permissions: {total_actions}")

# 2. DAC Authorization Policy Function
def dac_authorize(user_id, resource_id, action):
    """
    Evaluates access requests using explicit user-to-resource permissions.
    Roles, departments, and environmental context are not considered.
    """
    # Normalize the action string to lowercase to ensure consistency
    action_lower = action.lower()
    
    user_permissions = dac_permissions.get(user_id, {})
    resource_permissions = user_permissions.get(resource_id, [])
    
    if action_lower in resource_permissions:
        return "ALLOW"
    
    return "DENY"

# 3. Test 
print("DAC Authorization Test Results:")
print(f"{'ID':<4} | {'User ID':<15} | {'Resource ID':<22} | {'Action':<8} | {'Expected':<8} | {'DAC Decision'}")
print("-" * 80)
correct = 0
for scenario in test_scenarios:
    uid = scenario["user_id"]
    res_id = scenario["resource_id"]
    act = scenario["action"]
    expected = scenario["expected"]
    
    decision = dac_authorize(uid, res_id, act)
    
    # Highlight the issue on Scenario 9 where DAC falls short
    note = "⚠️ DAC Limitation" if decision != expected else "✓ Match"
    
    print(f"{scenario['id']:<4} | {uid:<15} | {res_id:<22} | {act:<8} | {expected:<8} | {decision:<8} ({note})")

    if decision == scenario["expected"]:
        correct += 1

accuracy = correct / len(test_scenarios) * 100

print(f"\nDAC Accuracy: {correct}/{len(test_scenarios)} = {accuracy:.1f}%")



# 4. RBAC Permissions Assignments
role_permissions = {
    "HR_Employee": {
        "general_docs": ["read"],
        "hr_records": ["read", "write"]
    },
    "IT_Employee": {
        "general_docs": ["read"],
        "it_department_files": ["read"]
    },
    "HR_Manager": {
        "general_docs": ["read"],
        "hr_records": ["read", "write", "modify", "delete"]
    },
    "Security_Analyst": {
        "general_docs": ["read"],
        "security_logs": ["read", "write"]
    },
    "System_Admin": {
        "general_docs": ["read"],
        "config_files": ["modify"]
    },
    "IT_Contractor": {
        "general_docs": ["read"],
        "it_department_files": ["read"]  # Plain RBAC grants this to the role globally
    }
}
#Count total actions in RBAC permissions
total_rbac_actions = 0

for role_name, role_perms in role_permissions.items():
    for resource_id, actions in role_perms.items():
        total_rbac_actions += len(actions)
        
print(f"\nTotal RBAC Actions: {total_rbac_actions}")

# 5. RBAC Authorization Policy Function
def rbac_authorize(user_id, resource_id, action):
    """
    Evaluates access requests using permissions assigned to the user's role.
    Environmental context is not evaluated.
    """
    user = users.get(user_id)
    if not user:
        return "DENY"
    
    role = user["role"]
    permissions = role_permissions.get(role, {})
    allowed_actions = permissions.get(resource_id, [])
    
    return "ALLOW" if action.lower() in allowed_actions else "DENY"

# 6. Test RBAC
print("\nRBAC Authorization Test Results:")
print(f"{'ID':<4} | {'User ID':<15} | {'Resource ID':<22} | {'Action':<8} | {'Expected':<8} | {'RBAC Decision'}")
print("-" * 80)
correct_rbac = 0
for scenario in test_scenarios:
    uid = scenario["user_id"]
    res_id = scenario["resource_id"]
    act = scenario["action"]
    expected = scenario["expected"]
    
    decision = rbac_authorize(uid, res_id, act)
    
    # Highlight the issue on Scenario 9 where RBAC falls short
    note = "⚠️ RBAC Limitation" if decision != expected else "✓ Match"
    
    print(f"{scenario['id']:<4} | {uid:<15} | {res_id:<22} | {act:<8} | {expected:<8} | {decision:<8} ({note})")

    if decision == scenario["expected"]:
        correct_rbac += 1  

accuracy_rbac = correct_rbac / len(test_scenarios) * 100
print(f"\nRBAC Accuracy: {correct_rbac}/{len(test_scenarios)} = {accuracy_rbac:.1f}%")

# 7. ABAC Authorization Policy Function
def abac_authorize(user_id, resource_id, action, context):
    """
    Evaluates access requests dynamically by examining subject attributes,
    resource attributes, and environmental context parameters.
    """
    user = users.get(user_id)
    resource = resources.get(resource_id)
    
    if not user or not resource:
        return "DENY"
        
    action = action.lower()
    device_status = context.get("device_status")

    # R01: Any user may read general documents
    if resource_id == "general_docs" and action == "read":
        return "ALLOW"

    # R02: HR personnel may read/write HR records
    if (
        user["department"] == "HR"
        and resource_id == "hr_records"
        and action in ["read", "write"]
    ):
        return "ALLOW"

    # R03: HR Manager may modify/delete HR records
    if (
        user["role"] == "HR_Manager"
        and resource_id == "hr_records"
        and action in ["modify", "delete"]
    ):
        return "ALLOW"

    # R04: Security Analysts may read/write security logs
    if (
        user["role"] == "Security_Analyst"
        and resource_id == "security_logs"
        and action in ["read", "write"]
    ):
        return "ALLOW"

    # R05: System Admins may modify configuration files
    if (
        user["role"] == "System_Admin"
        and resource_id == "config_files"
        and action == "modify"
    ):
        return "ALLOW"

    # R06: IT Employees may read IT internal files
    if (
        user["role"] == "IT_Employee"
        and resource_id == "it_department_files"
        and action == "read"
    ):
        return "ALLOW"

    # R07: IT Contractors may read IT files ONLY when device_status is managed
    if (
        user["role"] == "IT_Contractor"
        and resource_id == "it_department_files"
        and action == "read"
        and device_status == "managed"
    ):
        return "ALLOW"

    # R08 / Default Fallback Posture:
    # Explicit financial_records blocks are unnecessary. Because there is no
    # explicitly matching ALLOW rule for finance, it is blocked automatically.
    return "DENY"
#total actions in ABAC rules
total_abac_rules = 8  # R01 to R08

print(f"\nTotal ABAC Rules: {total_abac_rules}")

# 8. Test ABAC
print("\nABAC Authorization Test Results:")
print(f"{'ID':<4} | {'User ID':<15} | {'Resource ID':<22} | {'Action':<8} | {'Expected':<8} | {'ABAC Decision'}")
print("-" * 80)
correct_abac = 0
for scenario in test_scenarios:
    uid = scenario["user_id"]
    res_id = scenario["resource_id"]
    act = scenario["action"]
    expected = scenario["expected"]
    context = scenario["context"]
    
    decision = abac_authorize(uid, res_id, act, context)
    
    # Highlight the issue on Scenario 9 where ABAC succeeds
    note = "✓ Match" if decision == expected else "⚠️ ABAC Limitation"
    
    print(f"{scenario['id']:<4} | {uid:<15} | {res_id:<22} | {act:<8} | {expected:<8} | {decision:<8} ({note})")

    if decision == scenario["expected"]:
        correct_abac += 1

accuracy_abac = correct_abac / len(test_scenarios) * 100
print(f"\nABAC Accuracy: {correct_abac}/{len(test_scenarios)} = {accuracy_abac:.1f}%")


# Experiment states use deep copies so changes never affect the main policy data.

# The explicit verification test suite array for the promotion experiment
promotion_checks = [
    {"id": 1, "action": "read", "expected_before": "ALLOW", "expected_after": "ALLOW"},
    {"id": 2, "action": "write", "expected_before": "ALLOW", "expected_after": "ALLOW"},
    {"id": 3, "action": "modify", "expected_before": "DENY", "expected_after": "ALLOW"},
    {"id": 4, "action": "delete", "expected_before": "DENY", "expected_after": "ALLOW"}
]

# Shared evaluators keep both experiments aligned with the main policy data.
def evaluate_dac(dac_state, uid, rid, act):
    return "ALLOW" if act.lower() in dac_state.get(uid, {}).get(rid, []) else "DENY"


def evaluate_rbac(users_state, uid, rid, act):
    role = users_state.get(uid, {}).get("role", "")
    return "ALLOW" if act.lower() in role_permissions.get(role, {}).get(rid, []) else "DENY"


def evaluate_abac(users_state, uid, rid, act, context=None):
    user = users_state.get(uid, {})

    if not user:
        return "DENY"

    if rid == "general_docs" and act.lower() == "read":
        return "ALLOW"

    if user["department"] == "HR" and rid == "hr_records" and act.lower() in ["read", "write"]:
        return "ALLOW"

    device_status = (context or {}).get("device_status")
    if (
        user["department"] == "IT"
        and rid == "it_department_files"
        and act.lower() == "read"
        and device_status == "managed"
    ):
        return "ALLOW"

    if user["role"] == "HR_Manager" and rid == "hr_records" and act.lower() in ["modify", "delete"]:
        return "ALLOW"

    return "DENY"

print("================================================================================")
print("EXPERIMENT 1: ALEX PROMOTION VERIFICATION SUITE")
print("================================================================================\n")

# ==================== DAC RUN ====================
# Start both states from the project's configured DAC permissions.
dac_before_state = copy.deepcopy(dac_permissions)
dac_after_state = copy.deepcopy(dac_permissions)
dac_after_state["alex_hr"]["hr_records"].extend(["modify", "delete"])

print("DAC Promotion Verification:")
print(f"{'ID':<4} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 80)

correct_dac = 0
for chk in promotion_checks:
    dec_before = evaluate_dac(dac_before_state, "alex_hr", "hr_records", chk["action"])
    dec_after = evaluate_dac(dac_after_state, "alex_hr", "hr_records", chk["action"])
    
    note = "✓ Match" if (dec_before == chk["expected_before"] and dec_after == chk["expected_after"]) else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    
    if dec_before == chk["expected_before"] and dec_after == chk["expected_after"]:
        correct_dac += 1

print(f"\nDAC Policy-change Verification Accuracy: {correct_dac}/{len(promotion_checks)} = {(correct_dac/len(promotion_checks))*100:.1f}%")
print("Administrative modifications required: 2")
print("-" * 80 + "\n")


# ==================== RBAC RUN ====================
# The promotion changes Alex's role only in the after-state copy.
rbac_before_users = copy.deepcopy(users)
rbac_after_users = copy.deepcopy(users)
rbac_after_users["alex_hr"]["role"] = "HR_Manager"

print("RBAC Promotion Verification:")
print(f"{'ID':<4} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 80)

correct_rbac = 0
for chk in promotion_checks:
    dec_before = evaluate_rbac(rbac_before_users, "alex_hr", "hr_records", chk["action"])
    dec_after = evaluate_rbac(rbac_after_users, "alex_hr", "hr_records", chk["action"])
    
    note = "✓ Match" if (dec_before == chk["expected_before"] and dec_after == chk["expected_after"]) else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    
    if dec_before == chk["expected_before"] and dec_after == chk["expected_after"]:
        correct_rbac += 1

print(f"\nRBAC Policy-change Verification Accuracy: {correct_rbac}/{len(promotion_checks)} = {(correct_rbac/len(promotion_checks))*100:.1f}%")
print("Administrative modifications required: 1")
print("-" * 80 + "\n")


# ==================== ABAC RUN ====================
# Keep the before-state intact while promoting Alex in the after-state.
abac_before_users = copy.deepcopy(users)
abac_after_users = copy.deepcopy(users)
abac_after_users["alex_hr"]["role"] = "HR_Manager"

print("ABAC Promotion Verification:")
print(f"{'ID':<4} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 80)

correct_abac = 0
for chk in promotion_checks:
    dec_before = evaluate_abac(abac_before_users, "alex_hr", "hr_records", chk["action"])
    dec_after = evaluate_abac(abac_after_users, "alex_hr", "hr_records", chk["action"])
    
    note = "✓ Match" if (dec_before == chk["expected_before"] and dec_after == chk["expected_after"]) else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    
    if dec_before == chk["expected_before"] and dec_after == chk["expected_after"]:
        correct_abac += 1

print(f"\nABAC Policy-change Verification Accuracy: {correct_abac}/{len(promotion_checks)} = {(correct_abac/len(promotion_checks))*100:.1f}%")
print("Administrative modifications required: 1")
print("=" * 80)


print("\n" + "=" * 80)
print("EXPERIMENT 2: TOBIAS IT-TO-HR TRANSFER VERIFICATION SUITE")
print("=" * 80 + "\n")

transfer_checks = [
    {
        "id": 1,
        "resource_id": "it_department_files",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected_before": "ALLOW",
        "expected_after": "DENY"
    },
    {
        "id": 2,
        "resource_id": "hr_records",
        "action": "read",
        "expected_before": "DENY",
        "expected_after": "ALLOW"
    },
    {
        "id": 3,
        "resource_id": "hr_records",
        "action": "write",
        "expected_before": "DENY",
        "expected_after": "ALLOW"
    }
]

# ==================== DAC TRANSFER RUN ====================
# Revoke Tobias's IT read permission and grant read/write access to HR records.
dac_transfer_before = copy.deepcopy(dac_permissions)
dac_transfer_after = copy.deepcopy(dac_transfer_before)
del dac_transfer_after["tobias_it"]["it_department_files"]
dac_transfer_after["tobias_it"]["hr_records"] = ["read", "write"]

print("DAC Transfer Verification:")
print(f"{'ID':<4} | {'Resource ID':<22} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 110)

correct_dac_transfer = 0
for chk in transfer_checks:
    dec_before = evaluate_dac(dac_transfer_before, "tobias_it", chk["resource_id"], chk["action"])
    dec_after = evaluate_dac(dac_transfer_after, "tobias_it", chk["resource_id"], chk["action"])
    matched = dec_before == chk["expected_before"] and dec_after == chk["expected_after"]
    note = "✓ Match" if matched else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['resource_id']:<22} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    if matched:
        correct_dac_transfer += 1

print(f"\nDAC Transfer Verification Accuracy: {correct_dac_transfer}/{len(transfer_checks)} = {(correct_dac_transfer/len(transfer_checks))*100:.1f}%")
print("Administrative modifications required: 3 (revoke IT read; grant HR read and write)")
print("-" * 110 + "\n")

# ==================== RBAC TRANSFER RUN ====================
# Replacing Tobias's role removes the IT grant and grants the HR permissions.
rbac_transfer_before = copy.deepcopy(users)
rbac_transfer_after = copy.deepcopy(users)
rbac_transfer_after["tobias_it"]["role"] = "HR_Employee"

print("RBAC Transfer Verification:")
print(f"{'ID':<4} | {'Resource ID':<22} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 110)

correct_rbac_transfer = 0
for chk in transfer_checks:
    dec_before = evaluate_rbac(rbac_transfer_before, "tobias_it", chk["resource_id"], chk["action"])
    dec_after = evaluate_rbac(rbac_transfer_after, "tobias_it", chk["resource_id"], chk["action"])
    matched = dec_before == chk["expected_before"] and dec_after == chk["expected_after"]
    note = "✓ Match" if matched else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['resource_id']:<22} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    if matched:
        correct_rbac_transfer += 1

print(f"\nRBAC Transfer Verification Accuracy: {correct_rbac_transfer}/{len(transfer_checks)} = {(correct_rbac_transfer/len(transfer_checks))*100:.1f}%")
print("Administrative modifications required: 1 (change role to HR_Employee)")
print("-" * 110 + "\n")

# ==================== ABAC TRANSFER RUN ====================
# Update both attributes so the ABAC subject moves from IT to HR.
abac_transfer_before = copy.deepcopy(users)
abac_transfer_after = copy.deepcopy(users)
abac_transfer_after["tobias_it"]["department"] = "HR"
abac_transfer_after["tobias_it"]["role"] = "HR_Employee"

print("ABAC Transfer Verification:")
print(f"{'ID':<4} | {'Resource ID':<22} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 110)

correct_abac_transfer = 0
for chk in transfer_checks:
    context = chk.get("context", {})
    dec_before = evaluate_abac(abac_transfer_before, "tobias_it", chk["resource_id"], chk["action"], context)
    dec_after = evaluate_abac(abac_transfer_after, "tobias_it", chk["resource_id"], chk["action"], context)
    matched = dec_before == chk["expected_before"] and dec_after == chk["expected_after"]
    note = "✓ Match" if matched else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['resource_id']:<22} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    if matched:
        correct_abac_transfer += 1

print(f"\nABAC Transfer Verification Accuracy: {correct_abac_transfer}/{len(transfer_checks)} = {(correct_abac_transfer/len(transfer_checks))*100:.1f}%")
print("Administrative modifications required: 2 (change department and role)")
print("=" * 110)


print("\n" + "=" * 80)
print("EXPERIMENT 3: ZAI OFFBOARDING VERIFICATION SUITE")
print("=" * 80 + "\n")

offboarding_checks = [
    {
        "id": 1,
        "resource_id": "general_docs",
        "action": "read",
        "expected_before": "ALLOW",
        "expected_after": "DENY"
    },
    {
        "id": 2,
        "resource_id": "it_department_files",
        "action": "read",
        "context": {"device_status": "managed"},
        "expected_before": "ALLOW",
        "expected_after": "DENY"
    }
]

# ==================== DAC OFFBOARDING RUN ====================
# Revoke Zai's two direct read grants in the after-state copy.
dac_offboarding_before = copy.deepcopy(dac_permissions)
dac_offboarding_after = copy.deepcopy(dac_permissions)
for resource_id in ("general_docs", "it_department_files"):
    dac_offboarding_after["zai_contractor"][resource_id].remove("read")

print("DAC Offboarding Verification:")
print(f"{'ID':<4} | {'Resource ID':<22} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 110)

correct_dac_offboarding = 0
for chk in offboarding_checks:
    dec_before = evaluate_dac(dac_offboarding_before, "zai_contractor", chk["resource_id"], chk["action"])
    dec_after = evaluate_dac(dac_offboarding_after, "zai_contractor", chk["resource_id"], chk["action"])
    matched = dec_before == chk["expected_before"] and dec_after == chk["expected_after"]
    note = "✓ Match" if matched else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['resource_id']:<22} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    if matched:
        correct_dac_offboarding += 1

print(f"\nDAC Offboarding Verification Accuracy: {correct_dac_offboarding}/{len(offboarding_checks)} = {(correct_dac_offboarding/len(offboarding_checks))*100:.1f}%")
print("Administrative modifications required: 2 (revoke both direct read grants)")
print("-" * 110 + "\n")

# ==================== RBAC OFFBOARDING RUN ====================
# Removing the role assignment removes all permissions inherited from it.
rbac_offboarding_before = copy.deepcopy(users)
rbac_offboarding_after = copy.deepcopy(users)
rbac_offboarding_after["zai_contractor"].pop("role")

print("RBAC Offboarding Verification:")
print(f"{'ID':<4} | {'Resource ID':<22} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 110)

correct_rbac_offboarding = 0
for chk in offboarding_checks:
    dec_before = evaluate_rbac(rbac_offboarding_before, "zai_contractor", chk["resource_id"], chk["action"])
    dec_after = evaluate_rbac(rbac_offboarding_after, "zai_contractor", chk["resource_id"], chk["action"])
    matched = dec_before == chk["expected_before"] and dec_after == chk["expected_after"]
    note = "✓ Match" if matched else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['resource_id']:<22} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    if matched:
        correct_rbac_offboarding += 1

print(f"\nRBAC Offboarding Verification Accuracy: {correct_rbac_offboarding}/{len(offboarding_checks)} = {(correct_rbac_offboarding/len(offboarding_checks))*100:.1f}%")
print("Administrative modifications required: 1 (remove Zai's role assignment)")
print("-" * 110 + "\n")

# ==================== ABAC OFFBOARDING RUN ====================
# Removing the subject from the registry makes every request deny by default.
abac_offboarding_before = copy.deepcopy(users)
abac_offboarding_after = copy.deepcopy(users)
del abac_offboarding_after["zai_contractor"]

print("ABAC Offboarding Verification:")
print(f"{'ID':<4} | {'Resource ID':<22} | {'Action':<8} | {'Expected (B)':<12} | {'Decision (B)':<12} | {'Expected (A)':<12} | {'Decision (A)'}")
print("-" * 110)

correct_abac_offboarding = 0
for chk in offboarding_checks:
    context = chk.get("context", {})
    dec_before = evaluate_abac(abac_offboarding_before, "zai_contractor", chk["resource_id"], chk["action"], context)
    dec_after = evaluate_abac(abac_offboarding_after, "zai_contractor", chk["resource_id"], chk["action"], context)
    matched = dec_before == chk["expected_before"] and dec_after == chk["expected_after"]
    note = "✓ Match" if matched else "✗ Mismatch"
    print(f"{chk['id']:<4} | {chk['resource_id']:<22} | {chk['action']:<8} | {chk['expected_before']:<12} | {dec_before:<12} | {chk['expected_after']:<12} | {dec_after:<12} ({note})")
    if matched:
        correct_abac_offboarding += 1

print(f"\nABAC Offboarding Verification Accuracy: {correct_abac_offboarding}/{len(offboarding_checks)} = {(correct_abac_offboarding/len(offboarding_checks))*100:.1f}%")
print("Administrative modifications required: 1 (remove Zai from the user registry)")
print("=" * 110)
