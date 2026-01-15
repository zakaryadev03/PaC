from scanner.kubernetes_scanner import load_kubernetes_config

result = load_kubernetes_config("examples/multi_pods.yaml")
print(result)
