# 설정 백업(network_backup)이 읽는 저장소 설정과 전용 RustFS 키. 두 문서 모두 읽기 전용이다.

path "inventory/data/config/config_backup" {
  capabilities = ["read"]
}

path "secrets/data/services/rustfs/config_backup" {
  capabilities = ["read"]
}
