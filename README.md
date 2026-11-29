# Access Control Model Comparison

This project compares Discretionary Access Control (DAC), Role-Based Access Control (RBAC), and Attribute-Based Access Control (ABAC) in a simulated enterprise Identity and Access Management (IAM) environment.

The implementation evaluates the models using:
- 10 predefined authorization scenarios
- Context-aware access requirements
- Promotion, department transfer, and offboarding experiments
- Administrative modification cost
- Post-change verification

## Results

| Model | Scenario Conformance | Lifecycle Modifications |
|---|---:|---:|
| DAC | 90% | 7 |
| RBAC | 90% | 3 |
| ABAC | 100% | 4 |

ABAC was the only implementation to correctly enforce the managed-device requirement, while RBAC required the fewest administrative changes during the tested lifecycle events.

## Run the Project

Requirements:
- Python 3.x
- No external packages required

Run:

```bash
python access_control_comparison.py
```


## Files

```text
access-control-model-comparison/
├── access_control_comparison.py
├── README.md
└── .gitignore
```

## Author

Xavier Ijewere  
