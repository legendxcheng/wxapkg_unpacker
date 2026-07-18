# wxapkg_unpacker

用于解密并解包桌面版微信缓存的 `.wxapkg` 文件，支持：

- `V1MMWX` 加密包；
- 已解密的普通 wxapkg；
- 微信 4.x 在 AES/XOR 分段处的 1 字节重叠格式；
- 一次处理单个文件、多个文件或目录中的全部 wxapkg；
- 安全路径校验，阻止包内文件写出目标目录。

## 环境

- Python 3.9+
- `pycryptodome`

安装依赖：

```powershell
python -m pip install -r requirements.txt
```

## 使用

解包单个文件：

```powershell
python .\unpack_wxapkg.py wx50e8e4e1d7e8bec7 .\__APP__.wxapkg
```

解包当前目录内的所有 wxapkg：

```powershell
python .\unpack_wxapkg.py wx50e8e4e1d7e8bec7 . -o .\unpacked
```

也保留解密后的 wxapkg 容器：

```powershell
python .\unpack_wxapkg.py wx50e8e4e1d7e8bec7 . -o .\unpacked --keep-decrypted
```

每个输入包会解到输出目录中以包名命名的独立子目录。原始 wxapkg 不会被修改。

## 说明

桌面微信的 `V1MMWX` 格式使用 appid 通过 PBKDF2 派生 AES 密钥：

- salt：`saltiest`
- 迭代次数：1000
- 哈希：SHA-1
- AES：256-bit CBC
- IV：`the iv: 16 bytes`

前 1024 字节经 AES-CBC 处理，后续内容使用 appid 倒数第二个字符异或。微信 4.x 的两段明文在偏移 1023 处重叠一个字节，工具已兼容这一细节。

请仅对你有权分析的软件包使用本工具。
