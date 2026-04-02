import requests
import ssl
import socket
from datetime import datetime
from jinja2 import Environment, FileSystemLoader

# ===== 安全响应头清单 =====
REQUIRED_HEADERS = [
    "X-Frame-Options",
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options"
]

# ===== 判断风险等级 =====
def get_risk_level(missing_count):
    if missing_count >= 3:
        return "高风险"
    elif missing_count >= 1:
        return "中风险"
    else:
        return "低风险"

# ===== 检测响应头 =====
def check_headers(url):
    try:
        resp = requests.get(url, timeout=5)
        headers = resp.headers
        missing = []
        for h in REQUIRED_HEADERS:
            if h not in headers:
                missing.append(h)
        return {
            "status": str(resp.status_code),
            "missing": missing,
            "risk": get_risk_level(len(missing))
        }
    except requests.exceptions.Timeout:
        return {"status": "超时", "missing": [], "risk": "未知"}
    except requests.exceptions.ConnectionError:
        return {"status": "无法连接", "missing": [], "risk": "未知"}

# ===== 检测SSL =====
def check_ssl(url):
    if not url.startswith("https://"):
        return {"https": False, "expired": None, "days_left": None, "risk": "高风险"}
    try:
        hostname = url.replace("https://", "").split("/")[0]
        context = ssl.create_default_context()
        conn = context.wrap_socket(
            socket.socket(socket.AF_INET),
            server_hostname=hostname
        )
        conn.settimeout(5)
        conn.connect((hostname, 443))
        cert = conn.getpeercert()
        conn.close()
        expire_date = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        days_left = (expire_date - datetime.now()).days
        if days_left < 0:
            risk = "高风险"
        elif days_left < 30:
            risk = "中风险"
        else:
            risk = "低风险"
        return {"https": True, "expired": days_left < 0, "days_left": days_left, "risk": risk}
    except:
        return {"https": True, "expired": None, "days_left": None, "risk": "未知"}

# ===== 主程序 =====
urls = open("urls.txt").readlines()

# 存放所有网站的检测结果
sites = []
high_count = 0
medium_count = 0
low_count = 0

print("开始扫描...\n")

for url in urls:
    url = url.strip()
    if not url:
        continue

    print("正在检测: " + url)

    h = check_headers(url)
    s = check_ssl(url)

    # 统计风险数量
    if h["risk"] == "高风险" or s["risk"] == "高风险":
        high_count += 1
    elif h["risk"] == "中风险" or s["risk"] == "中风险":
        medium_count += 1
    else:
        low_count += 1

    # 把结果打包成字典，存入sites列表
    sites.append({
        "url": url,
        "status": h["status"],
        "header_risk": h["risk"],
        "missing": h["missing"],
        "https": s["https"],
        "days_left": s["days_left"],
        "ssl_risk": s["risk"]
    })

# ===== 生成HTML报告 =====
# 加载模板文件
env = Environment(loader=FileSystemLoader("."))
template = env.get_template("template.html")

# 把数据填入模板，生成HTML
html = template.render(
    scan_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    total=len(sites),
    high_count=high_count,
    medium_count=medium_count,
    low_count=low_count,
    sites=sites
)

# 保存报告
with open("report.html", "w") as f:
    f.write(html)

print("\n扫描完成!")
print("HTML报告已生成: report.html")
