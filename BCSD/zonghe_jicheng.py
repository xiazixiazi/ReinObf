import argparse
import subprocess
import os
import re
import sys
import tempfile
import shutil
from pathlib import Path


import os
import sqlite3
import argparse
import subprocess
import time
import shutil
import sys
import glob

# 配置路径 (根据您的系统环境修改)
STRIP_TOOL = "strip"  # Linux/macOS strip工具路径 (Windows可能需要使用MinGW的strip)
BINDIFF_SCRIPT = "/home/test/my_lib/key_bb_adversary_dataset/bindiff_model/binary_diff_xiuzheng_dataset_read.py"  # 之前的比较脚本路径
IDA_PATH = "/home/test/my_program/idapro-8.2/idat64"  # IDA可执行文件路径
BINDIFF_PATH = "/usr/bin/bindiff"  # BinDiff可执行文件路径
TEMP_DIR = "/home/test/my_lib/key_bb_adversary_dataset/bindiff_model/temp_output_dir"  # 临时工作目录

def create_binexport(binary_path, output_dir):
    """
    使用 IDA Pro 和 BinExport 插件生成 .BinExport 文件
    返回生成的 .BinExport 文件路径
    """
    if not os.path.exists(binary_path):
        raise FileNotFoundError(f"二进制文件不存在: {binary_path}")
    
    binary_name = os.path.basename(binary_path)
    binexport_path = os.path.join(output_dir, binary_name + ".BinExport")
    
    
    print(f"[*] 正在使用 IDA 生成 BinExport 文件: {binary_path}")
    
    # 构建 IDA 命令行
    cmd = [
        IDA_PATH,
        "-OBinExportAutoAction:BinExportBinary",  # 启用 BinExport 插件
        f"-OBinExportModule:{binexport_path}",     # 指定输出文件
        "-A",                                     # 自动模式
        binary_path
    ]
    
    try:
        # 启动 IDA 进程
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        
        # 设置超时时间（大型文件可能需要更长时间）
        timeout = 600  # 10 分钟
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            stdout, stderr = process.communicate()
            raise RuntimeError(f"IDA 分析超时 ({timeout} 秒)")
        
        if process.returncode != 0:
            error_msg = stderr.decode() if stderr else stdout.decode()
            raise RuntimeError(f"IDA 分析失败 (退出码 {process.returncode}): {error_msg}")
        
        if not os.path.exists(binexport_path):
            # 检查是否有其他生成的文件
            possible_files = glob.glob(os.path.join(output_dir, binary_name + "*.BinExport"))
            if possible_files:
                binexport_path = possible_files[0]
                print(f"[*] 使用找到的 BinExport 文件: {binexport_path}")
            else:
                raise FileNotFoundError("BinExport 文件未生成")
        
        print(f"[+] BinExport 文件已创建: {binexport_path}")
        return binexport_path
    
    except Exception as e:
        # 清理可能生成的部分文件
        if os.path.exists(binexport_path):
            os.remove(binexport_path)
        raise e

def run_bindiff(primary_export, secondary_export, output_dir):
    """
    使用 BinDiff 比较两个 BinExport 文件
    返回生成的 BinDiff 数据库路径
    """
    primary_name = os.path.splitext(os.path.basename(primary_export))[0]
    secondary_name = os.path.splitext(os.path.basename(secondary_export))[0]
    bindiff_db = os.path.join(output_dir, f"{primary_name}_vs_{secondary_name}.BinDiff")
    
   
    print(f"[*] 正在使用 BinDiff 比较文件...")
    
    cmd = [
        BINDIFF_PATH,
        "--primary", primary_export,
        "--secondary", secondary_export,
        "--output_dir",output_dir
    ]
    
    try:
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        
        # 设置超时时间
        timeout = 300  # 5 分钟
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            raise RuntimeError(f"BinDiff 比较超时 ({timeout} 秒)")
        
        if process.returncode != 0:
            error_msg = stderr.decode() if stderr else stdout.decode()
            raise RuntimeError(f"BinDiff 比较失败 (退出码 {process.returncode}): {error_msg}")
        
        if not os.path.exists(bindiff_db):
            raise FileNotFoundError("BinDiff 数据库未生成")
        
        print(f"[+] BinDiff 数据库已创建: {bindiff_db}")
        return bindiff_db
    
    except Exception as e:
        # 清理可能生成的部分文件
        if os.path.exists(bindiff_db):
            os.remove(bindiff_db)
        raise e

def get_function_similarity(bindiff_db, function_identifier:str, search_by_name=False):
    """
    查询 BinDiff 数据库获取函数相似度
    根据提供的数据库结构 (main.sql) 修正查询逻辑
    """
    conn = None
    try:
        conn = sqlite3.connect(bindiff_db)
        cursor = conn.cursor()
        
        # 根据提供的数据库结构 (main.sql) 查询函数表
        table_name = 'function'
        
        # 查询函数 - 根据数据库结构修正
        if search_by_name:
            # 使用 name1 作为查询字段 (第一个文件中的函数名)
            query = f"""
                SELECT id, address1, name1, address2, name2, similarity, confidence 
                FROM {table_name} 
                WHERE name1 = ?
            """
            cursor.execute(query, (function_identifier,))
        else:
            hex_addr = function_identifier.lower().replace('0x', '')
            try:
                addr_int = int(hex_addr, 16)
            except ValueError:
                raise ValueError(f"无效的十六进制地址: {function_identifier}")
            
            # 使用 address1 作为查询字段 (第一个文件中的函数地址)
            query = f"""
                SELECT id, address1, name1, address2, name2, similarity, confidence 
                FROM {table_name} 
                WHERE address1 = ?
            """
            cursor.execute(query, (addr_int,))
        
        funcs = cursor.fetchall()
        
        if not funcs:
            # raise LookupError(f"找不到匹配函数: {function_identifier}")
            return {
            "primary_function": f"{function_identifier} (no_matched_function)",
            "matched_function": f"0x0000000001",
            "similarity": 0,
            "confidence": 0
        }
            
        # 处理多个匹配
        if len(funcs) > 1:
            print(f"找到多个匹配函数:")
            for i, (fid, addr1, name1, addr2, name2, sim, conf) in enumerate(funcs):
                print(f"{i+1}: 地址 [0x{addr1:x}] 名称 [{name1}] -> 匹配地址 [0x{addr2:x}] 名称 [{name2}]")
            
            try:
                choice = int(input("请选择序号: ")) - 1
                if choice < 0 or choice >= len(funcs):
                    raise ValueError
                row = funcs[choice]
            except:
                raise ValueError("无效选择")
        else:
            row = funcs[0]
        
        # 解包结果
        fid, addr1, name1, addr2, name2, similarity, confidence = row
        
        return {
            "primary_function": f"0x{addr1:x} ({name1})",
            "matched_function": f"0x{addr2:x} ({name2})",
            "similarity": similarity,
            "confidence": confidence
        }
        
    except sqlite3.Error as e:
        raise RuntimeError(f"数据库错误: {str(e)}")

    finally:
        if conn:
            conn.close()


def get_two_binfile_sim_withno_symbol_by_funcaddr(bin1:str,bin2:str,function_address:str):
    
    primary_export = None
    secondary_export = None
    bindiff_db = None
    
    try:
        # 步骤1: 为两个二进制文件生成 BinExport 文件
        print("\n" + "="*60)
        print("正在处理原始二进制文件...")
        primary_export = create_binexport(bin1, TEMP_DIR)
        
        print("\n" + "="*60)
        print("正在处理目标二进制文件...")
        secondary_export = create_binexport(bin2, TEMP_DIR)
        
        # 步骤2: 运行 BinDiff 比较
        print("\n" + "="*60)
        print("正在比较二进制文件...")
        bindiff_db = run_bindiff(primary_export, secondary_export, TEMP_DIR)
        
        # 步骤3: 查询函数相似度
        print("\n" + "="*60)
        print("正在查询函数相似度...")
        result = get_function_similarity(bindiff_db, function_address, search_by_name=False) 
        
        # 打印结果
        print("\n" + "="*60)
        print(f"原始函数: {result['primary_function']}")
        print(f"匹配函数: {result['matched_function']}")
        print(f"相似度: {result['similarity']:.2%}")
        print(f"置信度: {result['confidence']:.2%}")
        print("="*60)

        return result
        
    except Exception as e:
        print(f"\n[!] 错误: {str(e)}", file=sys.stderr)
        sys.exit(1)
    
    finally:
        # 清理临时文件
        if not True:
            print("\n[*] 清理临时文件...")
            files_to_remove = []
            if primary_export and os.path.exists(primary_export):
                files_to_remove.append(primary_export)
            if secondary_export and os.path.exists(secondary_export):
                files_to_remove.append(secondary_export)
            if bindiff_db and os.path.exists(bindiff_db):
                files_to_remove.append(bindiff_db)
            
            # 移除 IDA 可能生成的临时文件
            for bin_file in [args.primary_binary, args.secondary_binary]:
                if bin_file:
                    base_name = os.path.splitext(os.path.basename(bin_file))[0]
                    for ext in ['.id0', '.id1', '.id2', '.nam', '.til', '.i64', '.idb']:
                        temp_file = os.path.join(TEMP_DIR, base_name + ext)
                        if os.path.exists(temp_file):
                            files_to_remove.append(temp_file)
            
            for file_path in files_to_remove:
                try:
                    if os.path.isfile(file_path):
                        os.remove(file_path)
                        print(f"已删除: {file_path}")
                except Exception as e:
                    print(f"警告: 无法删除 {file_path} - {str(e)}")


######end


def extract_function_address(binary_path, function_name):
    """
    从带符号表的二进制文件中提取指定函数的地址
    使用nm工具读取符号表
    """
    try:
        # 运行nm命令获取符号表
        cmd = ["nm", "--defined-only", "--demangle", binary_path]
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        
        # 解析nm输出，查找函数符号
        pattern = re.compile(r'^([0-9a-fA-F]+)\s[Tt]\s' + re.escape(function_name) + r'$')
        for line in result.stdout.splitlines():
            match = pattern.match(line.strip())
            if match:
                return "0x" + match.group(1).lower()
        
        # 尝试不带demangle的匹配
        cmd_no_demangle = ["nm", "--defined-only", binary_path]
        result_no = subprocess.run(cmd_no_demangle, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        
        for line in result_no.stdout.splitlines():
            parts = line.strip().split()
            if len(parts) >= 3 and parts[2] == function_name and parts[1] in ['T', 't']:
                return "0x" + parts[0].lower()
        
        raise RuntimeError(f"函数 '{function_name}' 未在二进制文件 {binary_path} 中找到")
    
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"nm命令执行失败: {e.stderr}")

def strip_binary(input_path, output_path):
    """
    剥离二进制文件的符号表
    """
    try:
        # 使用strip工具移除符号表
        subprocess.run([STRIP_TOOL, "-s", "-o", output_path, input_path], check=True)
        return output_path
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"strip命令执行失败: {e.stderr}")
    except FileNotFoundError:
        raise RuntimeError("找不到strip工具。请确保它已安装并在PATH中")

def compare_stripped_binaries(primary_binary, secondary_binary, function_address):
    """
    使用之前的比较工具分析剥离后的二进制文件
    """
    try:
        # 调用之前的比较脚本
        cmd = [
            sys.executable,  # 使用当前Python解释器
            BINDIFF_SCRIPT,
            f"--primary_binary={primary_binary}",
            f"--secondary_binary={secondary_binary}",
            f"--function={function_address}",
        ]
        
        result = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
        
        # 提取相似度结果
        output = result.stdout
        similarity_match = re.search(r"相似度: ([\d.]+%)", output)
        confidence_match = re.search(r"置信度: ([\d.]+%)", output)
        
        if not similarity_match or not confidence_match:
            raise RuntimeError("未能在输出中找到相似度信息")
        
        return {
            "similarity": similarity_match.group(1),
            "confidence": confidence_match.group(1),
            "full_output": output
        }
    
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"比较脚本执行失败:\n{e.stderr}")

def  get_bin_sim_with_simbol_by_functionname(bin_file_with_symbol_path1:str,bin_file_with_symbol_path2:str,function_name:str):

    temp_dir="/home/test/my_lib/key_bb_adversary_dataset/bindiff_model/temp_output_dir_strip"
    try:
        # 步骤1: 从原始二进制文件中提取函数地址
        print(f"\n[1/4] 从原始二进制文件中提取函数地址: {bin_file_with_symbol_path1}")
        function_address = extract_function_address(bin_file_with_symbol_path1, function_name)
        print(f"    | 找到函数地址: {function_address}")
        
        # 步骤2: 从目标二进制文件中提取相同函数地址 (用于验证)
        try:
            secondary_address = extract_function_address(bin_file_with_symbol_path2, function_name)
            print(f"    | 目标文件中相同函数的地址: {secondary_address}")
        except RuntimeError as e:
            print(f"    | 警告: {str(e)}")
            secondary_address = "未知"
        
        # 步骤3: 剥离两个二进制文件的符号表
        print("\n[2/4] 剥离二进制文件的符号表")
        primary_stripped = os.path.join(temp_dir, f"{Path(bin_file_with_symbol_path1).name}.strip")
        secondary_stripped = os.path.join(temp_dir,f"{Path(bin_file_with_symbol_path2).name}.strip")
        
        print(f"    | 剥离原始文件: {bin_file_with_symbol_path1} -> {primary_stripped}")
        strip_binary(bin_file_with_symbol_path1, primary_stripped)
        
        print(f"    | 剥离目标文件: {bin_file_with_symbol_path2} -> {secondary_stripped}")
        strip_binary(bin_file_with_symbol_path2, secondary_stripped)
        
        # 步骤4: 使用之前的工具比较剥离后的二进制文件
        print("\n[3/4] 比较剥离后的二进制文件")
        print(f"    | 使用函数地址: {function_address}")
        result:dict = get_two_binfile_sim_withno_symbol_by_funcaddr(primary_stripped, secondary_stripped, function_address)
        
        # 打印结果
        print("\n[4/4] 分析结果")
        print("=" * 60)
        print(f"函数名称: {function_name}")
        print(f"原始文件地址: {function_address}")
        print(f"目标文件地址: {secondary_address}")
        print(f"相似度: {result['similarity']}")
        print(f"置信度: {result['confidence']}")
        print("=" * 60)
        
        # sim_result=["no",0]

        sim_result=result['similarity']

        return sim_result
        
    except Exception as e:
        print(f"\n[!] 错误: {str(e)}", file=sys.stderr)
        sys.exit(1)
    
    finally:
        # 清理临时文件
        if not True:
            print("\n[*] 清理临时文件...")
            try:
                shutil.rmtree(temp_dir)
                print(f"已删除临时目录: {temp_dir}")
            except Exception as e:
                print(f"警告: 无法删除临时目录 - {str(e)}")
        else:
            print(f"\n[*] 保留临时文件: {temp_dir}")


def main():
    parser = argparse.ArgumentParser(
        description='二进制函数相似度分析工具 (带符号表处理)',
        formatter_class=argparse.RawTextHelpFormatter
    )

    parser.add_argument('--function_name', default="usage",help='要分析的函数名称')
    parser.add_argument('--primary_binary', default="/home/test/my_lib/key_bb_adversary_dataset/bindiff_model/input/cat.out",help='原始二进制文件路径')
    parser.add_argument('--secondary_binary',default="/home/test/my_lib/key_bb_adversary_dataset/bindiff_model/input/foo.out", help='目标二进制文件路径')
    parser.add_argument('--keep-stripped', action='store_true',
                        help='保留剥离符号表后的临时文件')
    
    args = parser.parse_args()
    
    # 创建临时目录
    temp_dir = tempfile.mkdtemp(prefix="bin_diff_")
    print(f"[*] 临时目录: {temp_dir}")
    
    try:
        # 步骤1: 从原始二进制文件中提取函数地址
        print(f"\n[1/4] 从原始二进制文件中提取函数地址: {args.function_name}")
        function_address = extract_function_address(args.primary_binary, args.function_name)
        print(f"    | 找到函数地址: {function_address}")
        
        # 步骤2: 从目标二进制文件中提取相同函数地址 (用于验证)
        try:
            secondary_address = extract_function_address(args.secondary_binary, args.function_name)
            print(f"    | 目标文件中相同函数的地址: {secondary_address}")
        except RuntimeError as e:
            print(f"    | 警告: {str(e)}")
            secondary_address = "未知"
        
        # 步骤3: 剥离两个二进制文件的符号表
        print("\n[2/4] 剥离二进制文件的符号表")
        primary_stripped = os.path.join(temp_dir, "primary_stripped")
        secondary_stripped = os.path.join(temp_dir, "secondary_stripped")
        
        print(f"    | 剥离原始文件: {args.primary_binary} -> {primary_stripped}")
        strip_binary(args.primary_binary, primary_stripped)
        
        print(f"    | 剥离目标文件: {args.secondary_binary} -> {secondary_stripped}")
        strip_binary(args.secondary_binary, secondary_stripped)
        
        # 步骤4: 使用之前的工具比较剥离后的二进制文件
        print("\n[3/4] 比较剥离后的二进制文件")
        print(f"    | 使用函数地址: {function_address}")
        result = compare_stripped_binaries(primary_stripped, secondary_stripped, function_address)
        
        # 打印结果
        print("\n[4/4] 分析结果")
        print("=" * 60)
        print(f"函数名称: {args.function_name}")
        print(f"原始文件地址: {function_address}")
        print(f"目标文件地址: {secondary_address}")
        print(f"相似度: {result['similarity']}")
        print(f"置信度: {result['confidence']}")
        print("=" * 60)
        
        # 打印完整输出
        print("\n完整输出:")
        print("-" * 60)
        print(result['full_output'])
        print("-" * 60)
        
    except Exception as e:
        print(f"\n[!] 错误: {str(e)}", file=sys.stderr)
        sys.exit(1)
    
    finally:
        # 清理临时文件
        if not args.keep_stripped:
            print("\n[*] 清理临时文件...")
            try:
                shutil.rmtree(temp_dir)
                print(f"已删除临时目录: {temp_dir}")
            except Exception as e:
                print(f"警告: 无法删除临时目录 - {str(e)}")
        else:
            print(f"\n[*] 保留临时文件: {temp_dir}")

if __name__ == "__main__":
    # main()
    bin_file_with_symbol_path1="/home/test/my_lib/key_bb_adversary_dataset/bindiff_model/input/cat.out"
    bin_file_with_symbol_path2="/home/test/my_lib/key_bb_adversary_dataset/bindiff_model/input/foo.out"
    function_name="usage"
    sim=get_bin_sim_with_simbol_by_functionname(bin_file_with_symbol_path1,bin_file_with_symbol_path2,function_name)