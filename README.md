# java-wireguard

JavaでWireGuard互換VPNを自作する

## 内容

Linux標準WireGuardとのハンドシェイクおよび暗号化通信を実現し、
VPN経由でPingを通す。

暗号プリミティブには既存ライブラリを使用し、
WireGuardのプロトコル処理を自作する。

## 開発環境

- Java 25
- Maven
- Debian 13

## 注意事項

検証を目的とした実装であり、本番利用を想定しない。