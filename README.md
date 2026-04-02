# Web安全巡检工具

基于Python的自动化Web安全检测工具，可批量检测网站的安全配置问题。

## 功能特性

- URL存活检测：批量检测网站是否可以访问
- HTTP响应头检测：检测缺失的安全响应头配置
- SSL证书检测：检测证书有效期和HTTPS支持
- HTML报告生成：自动生成带风险等级颜色标记的网页报告

## 技术栈

- Python 3.12
- requests：发送HTTP请求
- ssl / socket：SSL证书检测
- jinja2：HTML报告模板渲染

## 使用方法

1. 克隆项目
git clone https://github.com/MaoTouy/web-security-scanner.git

2. 安装依赖
pip install requests jinja2

3. 在urls.txt里填写要检测的网址，每行一个

4. 运行
python3 scanner.py

5. 用浏览器打开生成的report.html查看报告

## 检测结果示例

- 高风险：缺失3个以上安全头，或SSL证书已过期
- 中风险：缺失1-2个安全头，或证书30天内到期
- 低风险：安全配置完整，证书有效

## 项目背景

个人学习项目，用于实践Python网络编程和Web安全基础知识。
