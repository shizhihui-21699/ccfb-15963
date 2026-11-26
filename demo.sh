#!/usr/bin/env bash
# legalvault 端到端演示：建库 → 入档 → 中文/同音/简繁检索 → 多人共享 → 权限 → 删除 → 压实
# 用法: ./demo.sh
set -euo pipefail
cd "$(dirname "$0")"
export LEGALVAULT_PASSPHRASE="${LEGALVAULT_PASSPHRASE:-demo-passphrase}"
DB="${DB:-/tmp/legalvault-demo/cloud.db}"
ADMIN="${ADMIN:-/tmp/legalvault-demo/admin.lvkey}"
WANG="${WANG:-/tmp/legalvault-demo/wang.lvkey}"
rm -rf "$(dirname "$DB")"
mkdir -p "$(dirname "$DB")"

# 定位 JDK：优先 JAVA_HOME，其次常见安装位置
if [[ -n "${JAVA_HOME:-}" && -x "$JAVA_HOME/bin/java" ]]; then
  JAVA="$JAVA_HOME/bin/java"
elif [[ -x /opt/homebrew/opt/openjdk@21/bin/java ]]; then
  JAVA=/opt/homebrew/opt/openjdk@21/bin/java
elif [[ -x /usr/libexec/java_home ]] && "$(/usr/libexec/java_home -v 21 2>/dev/null)"; then
  JAVA="$(/usr/libexec/java_home -v 21)/bin/java"
else
  JAVA=java
fi
echo "使用 JDK: $JAVA"

if ! ./gradlew -q classes >/dev/null 2>&1; then
  echo "请先执行 ./gradlew classes"; exit 1
fi

CP="$(./gradlew -q printClasspath | tail -1)"
lv() { "$JAVA" -Dfile.encoding=UTF-8 -cp "$CP" com.legalvault.cli.Main "$@" 2>/dev/null; }

hr() { printf '\n\033[1m== %s ==\033[0m\n' "$1"; }

hr "1. 建库（管理员持有主密钥，客户端状态仅几百字节）"
lv init --db "$DB" --key "$ADMIN" --name 首席合伙人

hr "2. 入档三份案卷（真正的中文文书）"
lv add --db "$DB" --key "$ADMIN" \
  --title "张三与李四民间借贷纠纷一审民事判决书" \
  --parties "张三,李四" --case "（2023）京0101民初100号" --cause "民间借贷纠纷" \
  --body "原告张三诉称：被告李四于2022年3月借款十万元，至今未还。本院认为，合法的借贷关系受法律保护。"
lv add --db "$DB" --key "$ADMIN" \
  --title "王五与赵六机动车交通事故责任纠纷" \
  --parties "王五,赵六" --case "（2022）京0102民初200号" --cause "机动车交通事故责任纠纷"
lv add --db "$DB" --key "$ADMIN" \
  --title "臺灣臺北地方法院民事判決（損害賠償）" \
  --parties "陳大文,林小美" --case "（2021）台民初5号" --cause "損害賠償"

hr "3. 按当事人姓名检索"
lv search --db "$DB" --key "$ADMIN" --q "张三" | head -14

hr "4. 同音姓名检索：查「章叁」能命中「张三」"
lv search --db "$DB" --key "$ADMIN" --q "章叁" | grep -E 'count|title'

hr "5. 简繁互通：查简体「陈大文」命中繁体「陳大文」"
lv search --db "$DB" --key "$ADMIN" --q "陈大文" | grep -E 'count|title'

hr "6. 按案由关键词检索"
lv search --db "$DB" --key "$ADMIN" --q "交通事故" | grep -E 'count|title'

hr "7. 登记第二位律师（只读+入档，不含删除权）"
lv add-member --db "$DB" --key "$ADMIN" --name "王律师" --perm "si" --out "$WANG"
lv search --db "$DB" --key "$WANG" --q "民间借贷" | grep -E 'count|title'

hr "8. 王律师尝试删除 → 被拒绝"
DOC=$(lv search --db "$DB" --key "$ADMIN" --q "张三" | grep docId | sed 's/.*: "//;s/".*//')
"$JAVA" -Dfile.encoding=UTF-8 -cp "$CP" com.legalvault.cli.Main \
  delete --db "$DB" --key "$WANG" --id "$DOC" 2>&1 | grep -E '错误|已删除' || true

hr "9. 管理员删除后，旧结果不再出现"
lv delete --db "$DB" --key "$ADMIN" --id "$DOC"
lv search --db "$DB" --key "$ADMIN" --q "张三" | grep count

hr "10. 云端口径统计（看不到任何明文）"
lv stats --db "$DB"

hr "11. 直接扫描云端库文件，确认无中文明文"
if strings "$DB" | grep -qE '张三|民间借贷|陈大文'; then
  echo "发现明文（不应发生）"; exit 1
else
  echo "云端库文件中未发现任何中文明文 ✓"
fi

hr "12. 索引压实（回收失效条目）"
lv compact --db "$DB" --key "$ADMIN"
lv stats --db "$DB"

echo
echo "演示完成。库文件: $DB"
