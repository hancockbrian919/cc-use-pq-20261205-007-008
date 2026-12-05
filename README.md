# 展区 DNS 解析台

展览访客与工作人员可使用同一个服务名称，但从各自分区取得符合权限的地址。网络管理员为每个解析台签发有明确生效时间的服务目录。会场值班员可以先预置和预览，再凭当前版本确认切换。解析台仅回答本机配置的展区名称，没有递归或上游转发。

## 本机运行

需要 Node.js 22.23.4 与 npm 10.9.9。使用 Node 内置的 SQLite、密码库和 socket 模块。UDP 和 TCP 监听共享同一回环端口。监听器由运维配置到一个固定分区，查询自身不能切换分区。两个监听器都在回环地址时，同一个本机账户可以选择端口。实际接入应由部署方根据网络隔离将每个分区送入对应监听器。

```sh
npm test
npm run build
npm run acceptance
```

业务验收生成两座合成解析台的 Ed25519 签名及临时数据库，通过真实 DNS 查询比较两个分区，办理版本切换、重启、退场、预览和事后对账。端口使用关闭时可回收的随机本机端口。

## 策略文件

每个解析台的 SQLite 文件在首次打开时绑定解析台名与 Ed25519 公钥指纹。公钥使用 PEM，签发私钥应在管理端保护。策略 `version` 为 1，`station` 对应解析台名，`serial` 为正整数，`notBefore` 和 `notAfter` 为 UTC 毫秒。有效期至多十四天。时间窗口包含起点，排除终点。

`profiles` 至多 32 项。每项含 `id` 与 `zones`。一个分区允许的后缀位于 `event.test`，后缀边界按完整标签匹配。`records` 每项指定 `name`、`profile`、`ttl`、`startsAt`、`endsAt` 和 `addresses`。记录的窗口须在策略窗口内，名称须属于其分区。每条可有 1 至 24 个 IPv4 地址，TTL 为 1 至 300 秒。相同名称允许在两个授权分区取得不同地址。签发会归一化列表顺序后签名，输出由 `document` 和 `signature` 构成。

### 同名活动时段交接

同一分区、同一名称在一天中可能先后承载两个活动（上午作品导引、下午另一场活动），两者各有获批地址与使用时间。记录可用可选 `slot` 标识（缺省为 `primary`）区分同一名称下的不同时段；同一 `profile`/`name` 允许携带多条不同 `slot` 的记录，按 `startsAt` 排序构成一次发布计划内的交接链，其他名称仍按单条记录照常解析。

- 相邻 slot 的主服务窗口默认不得重叠。确需两段同时继续（前一场提前撤场、少数已开始的操作仍要完成）时，由退场 slot 显式给出 `holdUntil`：它声明旧地址在确切边界前仍可兑现。`holdUntil` 不得早于本 slot 的 `endsAt`，其超出本窗口的并行部分至多 300 秒（与可对外承诺的最长 TTL 同界），且不得越过后继 slot 的可兑现终点；没有后继 slot 的记录不允许声明 `holdUntil`。
- 解析在后继 slot 起点起只返回新活动地址，新入口永远拿不到已退场地址；后继未开始而旧 slot 仍在其窗口或延续期内时，继续兑现旧地址，并在答复中标记 `holding`。答复 TTL 始终按所选 slot 自身剩余可兑现时间与策略到期夹紧，新活动不会因为贴近切换而得到一个即将失效的长缓存。窗口之间没有任何 slot 可兑现时返回 NXDOMAIN。
- 已对外承诺不可被未来版本反向改写：激活新版本时，已经生效的 slot 其起点与地址集被锁定，服务窗口只允许缩短（提前撤场），延续期不得超过上一版已承诺的终点；尚未生效的 slot 仍可临时改期。激活事件会登记 `earlyTeardowns`（承诺终点、修订终点与延续边界）和 `handoffs` 等交接事实。历史版本连同签名、摘要与生命周期事件只追加保存，事后 `revision` 与 `explain` 读到的是当时实际承诺，而不是最新改期。

```json
{
  "version": 1,
  "station": "gallery",
  "serial": 1,
  "notBefore": 1796500000000,
  "notAfter": 1796503600000,
  "profiles": [{"id":"visitor","zones":["public.event.test"]}],
  "records": [
    {"name":"mainscreen.public.event.test","profile":"visitor","slot":"guide","ttl":30,
     "startsAt":1796500000000,"endsAt":1796501800000,"holdUntil":1796501980000,
     "addresses":["203.0.113.10"]},
    {"name":"mainscreen.public.event.test","profile":"visitor","slot":"forum","ttl":20,
     "startsAt":1796501920000,"endsAt":1796503000000,
     "addresses":["203.0.113.20"]}
  ]
}
```

使用自己的演练时间和机构生成的 Ed25519 密钥。签发输出可保存为文件。控制命令使用本地文件访问权限，可以在监听程序继续服务时调用。

```sh
node ops/cli.js sign --input policy.json --private-key signer-private.pem > signed.json
node ops/cli.js stage --database gallery.sqlite --station gallery --public-key signer-public.pem --input signed.json
node ops/cli.js activate --database gallery.sqlite --station gallery --public-key signer-public.pem --serial 1 --expects none
node ops/cli.js serve --database gallery.sqlite --station gallery --public-key signer-public.pem --listen visitor:8053
node ops/cli.js query --port 8053 --name schedule.public.event.test
```

## 切换、查询和退场

- `stage` 校验签名、解析台名、策略范围和序号，然后保存候选。再次上传同一文件可查到原答复。同序号换文件会失败，小于已接收水位的未知序号也会失败。
- `preview --at <UTC毫秒>` 对照当前和候选版本，列出授权后缀及目录变化、候选在该时刻可否生效，以及可能中断的名称和地址；同名多 slot 的发布还会汇总 `handoffPlans`（交接双方、后继起点、是否并行、旧 slot 可兑现终点）。预览不提交状态。
- `activate --serial <候选> --expects <当前或none>` 只在候选有效窗口内生效，要求当前版本仍和操作时的预期一致。值班员可以重试已成功的同一请求。旧版只留历史，无法重新激活。
- `withdraw --serial <当前> --reason <原因>` 撤下当前策略。原因可用 `operator-stop`、`event-ended` 或 `configuration-error`。到期也停止服务，首次观察到到期时会持久登记。新查询无法用旧版本回退。已发出的 DNS 缓存应由客户端按 TTL 失效，撤回无法远程删除客户端持有的回答。
- `status` 给出当前和候选的摘要和状态，`revision --serial <序号>` 给出历史版本及其活动。 `explain --profile <分区> --name <名称>` 给本地运维解释该查询的授权后缀、名称下各 slot 的窗口与状态（`waiting`/`live`/`holding`/`closed`）、当前会被选中的 slot 与上一版本对该名称的实际承诺，`changes --after <事件号> --limit <数量>` 按事件顺序翻页。
- `counters --from <UTC毫秒> --through <UTC毫秒>` 查询最近 72 小时内按分钟、策略代、分区、传输和解析决定聚合的计数。可选 `--profile`。统计不含查询名称与客户端地址，按批提交。宕机可能丢失尚未提交的计数。 `audit` 校验持久策略签名及其生命周期记录，出现不一致时返回非零退出。
- 业务判断依赖解析台的可信本机时间。运行期间或相对上一次持久策略变化发现时间回拨时，会返回服务不可用。没有观察到的回拨无法从离线数据库独立推定。

DNS 查询使用 IN 类，支持 A 地址记录。授权范围内不存在当前记录时返回 NXDOMAIN。记录存在而类型不适用时返回空成功。越界或分区未启用时返回 REFUSED。没有有效策略时返回 SERVFAIL。UDP 使用 512 字节预算或合法 EDNS 预算，最大 1232 字节，超出时保留完整问题并设置截断位，客户端可通过 TCP 取得完整地址集。`query` 默认自动重试，也可用 `--transport` 指定传输。
