import subprocess
import re
import sys

# 工具函数：运行命令并返回输出
def run_cmd(cmd):
    result = subprocess.run(cmd, shell=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return result.stdout

# 获取函数大小
def get_function_size(binary_path, func_name):
    cmd = f"readelf -s {binary_path}"
    output = run_cmd(cmd)
    pattern = re.compile(r'\d+:\s+[0-9a-fA-F]+\s+(\d+)\s+FUNC\s+GLOBAL\s+DEFAULT\s+\d+\s+' + re.escape(func_name))
    for line in output.splitlines():
        match = pattern.search(line)
        if match:
            return int(match.group(1))
    return None

# 获取平均执行时间
def get_avg_execution_time(binary_path, iterations=500):
    times = []

    # pattern = re.compile(r'函数执行时间:\s*([0-9.]+)\s*秒')
    pattern = re.compile(r'(?:函数执行时间|Function execution time)\s*:\s*([0-9.]+)(?:\s+秒| seconds)')

    for _ in range(iterations):
        output = run_cmd(binary_path)
        match = pattern.search(output)
        if match:
            times.append(float(match.group(1)))
        else:
            print("未找到执行时间输出")
    return sum(times) / len(times) if times else None

# 主函数
def measure_overhead(original_binary, obfuscated_binary,func_name=""):
    # func_name = "SHA256_Update"

    # 获取体积
    size_orig = get_function_size(original_binary, func_name)
    size_obf = get_function_size(obfuscated_binary, func_name)

    if size_orig is None or size_obf is None:
        print("无法获取函数体积，请确保符号表存在且函数名正确。")
        return

    size_change = size_obf - size_orig
    size_change_rate = size_change / size_orig

    print(f"原始函数大小: {size_orig} bytes")
    print(f"混淆后函数大小: {size_obf} bytes")
    print(f"大小变化: {size_change} bytes")
    print(f"大小变化率: {size_change_rate:.4%}")

    # 获取执行时间
    time_orig = get_avg_execution_time(original_binary)
    time_obf = get_avg_execution_time(obfuscated_binary)

    if time_orig is None or time_obf is None:
        print("无法获取执行时间，请确保输出中包含时间信息。")
        return

    time_change = time_obf - time_orig
    time_change_rate = time_change / time_orig

    print(f"原始执行时间（平均）: {time_orig:.9f} 秒")
    print(f"混淆后执行时间（平均）: {time_obf:.9f} 秒")
    print(f"时间变化: {time_change:.9f} 秒")
    print(f"时间变化率: {time_change_rate:.6%}")
    return size_change_rate,time_change_rate

if __name__ == "__main__":
    import sys
    if len(sys.argv) != 4:
        print("用法: python analyze.py original.out obfuscated.out")
    else:
       size_overhead,runtime_overhead=measure_overhead(sys.argv[1], sys.argv[2],sys.argv[3])
    # orig_out_file_path="/home/test/my_lib/openssl_test/openssl-obf-experiment/sha256/b.out"
    # obf_out_file_path="/home/test/my_lib/openssl_test/openssl-obf-experiment/sha256/sha256_with_main_named_obf.out"
    # measure_overhead(original_binary=orig_out_file_path,obfuscated_binary=obf_out_file_path)