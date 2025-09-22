#include "extract_statistics_feature_pass.h"
#include "llvm/ADT/SCCIterator.h"
#include "llvm/Analysis/CFG.h"
#include "llvm/IR/InstIterator.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Analysis/DominanceFrontier.h"
#include "llvm/Analysis/PostDominators.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Module.h"
// #include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"  // 包含所有指令类型的定义

using namespace llvm;

// 注册Pass
char CriticalBlockPass::ID = 0;
static RegisterPass<CriticalBlockPass> X("critical-block", 
                                        "Critical Basic Block Identification Pass", 
                                        false, 
                                        false);

// 命令行参数配置
static cl::opt<unsigned> TopKCount(
  "critical-topk", cl::init(3),
  cl::desc("Number of top critical blocks to select"));

static cl::opt<std::string> OutputDir(
  "critical-output-dir", cl::init("./"),
  cl::desc("Directory to save JSON output files"));

void CriticalBlockPass::getAnalysisUsage(AnalysisUsage &AU) const {
  AU.addRequired<DominatorTreeWrapperPass>();
  AU.addRequired<LoopInfoWrapperPass>();
  AU.setPreservesAll();
}

// 实现BFS查找最短路径
unsigned CriticalBlockPass::findShortestPath(BasicBlock *Start, BasicBlock *End) {
  if (Start == End) return 0;
  
  std::queue<BasicBlock *> queue;
  std::map<BasicBlock *, unsigned> distances;
  
  queue.push(Start);
  distances[Start] = 0;
  
  while (!queue.empty()) {
    BasicBlock *Current = queue.front();
    queue.pop();
    
    for (BasicBlock *Succ : successors(Current)) {
      if (Succ == End) {
        return distances[Current] + 1;
      }
      
      if (distances.find(Succ) == distances.end()) {
        distances[Succ] = distances[Current] + 1;
        queue.push(Succ);
      }
    }
  }
  
  // 没有路径
  return UINT_MAX;
}

// 计算平均距离
unsigned CriticalBlockPass::computeAverageDistance(BasicBlock *BB, Function &F) {
  unsigned totalDistance = 0;
  unsigned reachableCount = 0;
  
  for (BasicBlock &Other : F) {
    if (BB == &Other) continue;
    
    unsigned distance = findShortestPath(BB, &Other);
    if (distance != UINT_MAX) {
      totalDistance += distance;
      reachableCount++;
    }
  }
  
  return reachableCount > 0 ? totalDistance / reachableCount : UINT_MAX;
}

bool CriticalBlockPass::runOnModule(Module &M) {
  // 设置输出目录
  outputDir = OutputDir;
  if (!outputDir.empty() && outputDir.back() != '/') {
    outputDir += '/';
  }
  
  // 清空模块数据
  moduleData.clear();
  
  // 处理每个函数
  for (Function &F : M) {
    if (F.isDeclaration()) continue; // 跳过函数声明
    
    // 获取分析结果
    DominatorTree &DT = getAnalysis<DominatorTreeWrapperPass>(F).getDomTree();
    LoopInfo &LI = getAnalysis<LoopInfoWrapperPass>(F).getLoopInfo();
    
    // 分析函数
    analyzeFunction(F, DT, LI);
  }
  
  // 保存模块数据
  saveModuleData(M);
  
  return false; // 没有修改IR
}


void CriticalBlockPass::analyzeFunction(Function &F, DominatorTree &DT, LoopInfo &LI) {
  // 初始化函数数据结构
  FunctionFeatures funcData;
  funcData.functionName = F.getName().str();
  funcData.totalBlocks = F.size();
  funcData.totalInstructions = 0;
  
  // 初始化blockData结构
  blockData.clear();
  for (BasicBlock &BB : F) {
    blockData[&BB] = BlockFeatures();
  }

  // 特征计算
  calculateStructuralFeatures(F, DT, LI);
  for (BasicBlock &BB : F) {
    calculateStatisticalFeatures(BB);
  }
  
  // 计算函数指令总数
  for (auto &entry : blockData) {
    funcData.totalInstructions += entry.second.numInstructions;
  }
  
  computeCentrality(F);
  normalizeFeatures(F);
  computeCriticality(F);
  
  // 收集函数数据
  for (auto &entry : blockData) {
    BasicBlock *BB = entry.first;
    BlockFeatures &features = entry.second;
    
    // 获取基本块名称（处理无名基本块）
    std::string blockName = BB->getName().str();
    if (blockName.empty()) {
      blockName = "bb" + std::to_string((uintptr_t)BB);
    }
    
    funcData.blocks[blockName] = features;
  }
  
  // 构建控制流图
  buildControlFlowGraph(F, funcData);
  
  // 识别关键块
  std::vector<std::pair<BasicBlock*, BlockFeatures>> sortedBlocks;
  for (auto &entry : blockData) {
    sortedBlocks.push_back(entry);
  }
  
  std::sort(sortedBlocks.begin(), sortedBlocks.end(),
    [](const auto &a, const auto &b) {
      return a.second.criticality > b.second.criticality;
    });
  
  // 保存Top-K关键块
  for (unsigned i = 0; i < TopKCount && i < sortedBlocks.size(); ++i) {
    BasicBlock *BB = sortedBlocks[i].first;
    auto &features = sortedBlocks[i].second;
    
    // 获取基本块名称（处理无名基本块）
    std::string blockName = BB->getName().str();
    if (blockName.empty()) {
      blockName = "bb" + std::to_string((uintptr_t)BB);
    }
    
    funcData.criticalBlocks.push_back({blockName, features.criticality});
  }
  
  // 生成混淆方案
  generateObfuscationPlan(funcData);
  
  // 保存到模块数据
  moduleData[funcData.functionName] = funcData;
}

void CriticalBlockPass::buildControlFlowGraph(Function &F, FunctionFeatures &funcData) {
  for (BasicBlock &BB : F) {
    // 获取源基本块名称
    std::string sourceName = BB.getName().str();
    if (sourceName.empty()) {
      sourceName = "bb" + std::to_string((uintptr_t)&BB);
    }
    
    // 处理后继基本块 - 使用 getTerminator() 替代 TerminatorInst
    Instruction* terminator = BB.getTerminator();
    if (!terminator) continue;
    
    unsigned numSuccessors = terminator->getNumSuccessors();
    for (unsigned i = 0; i < numSuccessors; ++i) {
      BasicBlock* succBB = terminator->getSuccessor(i);
      
      // 获取目标基本块名称
      std::string targetName = succBB->getName().str();
      if (targetName.empty()) {
        targetName = "bb" + std::to_string((uintptr_t)succBB);
      }
      
      // 确定边类型
      std::string edgeType = "direct";
      
      // 使用 dyn_cast 检查具体指令类型
      if (BranchInst* BI = dyn_cast<BranchInst>(terminator)) {
        if (BI->isConditional() && numSuccessors == 2) {
          edgeType = (i == 0) ? "true" : "false";
        }
      } 
      else if (SwitchInst* SI = dyn_cast<SwitchInst>(terminator)) {
        edgeType = "case";
      } 
      else if (InvokeInst* II = dyn_cast<InvokeInst>(terminator)) {
        edgeType = (i == 0) ? "normal" : "exception";
      } 
      else if (IndirectBrInst* IBI = dyn_cast<IndirectBrInst>(terminator)) {
        edgeType = "indirect";
      } 
      else if (ResumeInst* RI = dyn_cast<ResumeInst>(terminator)) {
        edgeType = "exception";
      } 
      else if (ReturnInst* RI = dyn_cast<ReturnInst>(terminator)) {
        edgeType = "return";
      } 
      else if (UnreachableInst* UI = dyn_cast<UnreachableInst>(terminator)) {
        edgeType = "unreachable";
      }
      
      // 添加边
      funcData.edges.push_back({sourceName, targetName, edgeType});
    }
  }
}

void CriticalBlockPass::calculateStructuralFeatures(
    Function &F, DominatorTree &DT, LoopInfo &LI) {

  // 获取函数中基本块总数
  unsigned totalBlocks = 0;
  for (auto &BB : F) {
    ++totalBlocks;
  }

  // 更新DFS编号
  DT.updateDFSNumbers();
  
  // 支配节点计算
  for (BasicBlock &BB : F) {
    BlockFeatures &BF = blockData[&BB];
    
    // 支配节点数量
    DomTreeNode *node = DT.getNode(&BB);
    if (node) {
      BF.dominanceScore = (node->getDFSNumOut() - node->getDFSNumIn()) / 2+1;
      unsigned dominanceCount = (node->getDFSNumOut() - node->getDFSNumIn()) / 2 + 1;
      BF.norm_dominance = static_cast<float>(dominanceCount) / totalBlocks;
    }
    
    // 循环深度
    BF.loopDepth = LI.getLoopDepth(&BB);
  }
}

void CriticalBlockPass::calculateStatisticalFeatures(BasicBlock &BB) {
  BlockFeatures &BF = blockData[&BB];
  
  for (Instruction &I : BB) {
    BF.numInstructions++;
    
    // 指令类型统计
    if (isa<CallInst>(&I)) {
      BF.numCalls++;
      
      // 字符串引用检测
      CallInst *CI = dyn_cast<CallInst>(&I);
      for (unsigned i = 0; i < CI->getNumOperands(); ++i) {
        Value *op = CI->getOperand(i);
        GlobalVariable *GV = dyn_cast<GlobalVariable>(op->stripPointerCasts());
        if (GV && GV->hasInitializer()) {
          if (ConstantDataArray *CA = dyn_cast<ConstantDataArray>(GV->getInitializer())) {
            if (CA->isString()) {
              BF.numStrings++;
            }
          }
        }
      }
    }
    else if (isa<LoadInst>(&I) || isa<StoreInst>(&I)) {
      BF.numTransfers++;
    }
    else if (isa<BinaryOperator>(&I)) {
      BF.numArithmetic++;
    }
    
    // 统计常量操作数
    for (Value *op : I.operands()) {
      if (isa<Constant>(op) && !isa<GlobalValue>(op)) {
        BF.numConstants++;
      }
    }
  }
}

void CriticalBlockPass::computeCentrality(Function &F) {
  // 简化的中心性计算
  unsigned numBlocks = std::distance(F.begin(), F.end());
  
  // 计算接近中心性
  for (BasicBlock &BB : F) {
    BlockFeatures &BF = blockData[&BB];
    
    // 接近中心性 = 1 / 到其他块的平均距离
    unsigned avgDistance = computeAverageDistance(&BB, F);
    
    if (avgDistance != UINT_MAX && avgDistance > 0) {
      BF.closeness = 1.0f / avgDistance;
    } else {
      BF.closeness = 0.0f;
    }
    
    // 介数中心性简化计算
    unsigned inDegree = std::distance(pred_begin(&BB), pred_end(&BB));
    unsigned outDegree = std::distance(succ_begin(&BB), succ_end(&BB));
    BF.betweenness = (inDegree + outDegree) / static_cast<float>(numBlocks * 2);
  }
}

void CriticalBlockPass::normalizeFeatures(Function &F) {
  // 查找最大值用于归一化
  float maxDom = 0.0f, maxLoop = 0.0f, maxBetw = 0.0f, maxClos = 0.0f;
  float maxCalls = 0.0f, maxTrans = 0.0f, maxArith = 0.0f, maxStr = 0.0f, maxConst = 0.0f;
  
  for (auto &entry : blockData) {
    auto &BF = entry.second;
    maxDom = std::max(maxDom, static_cast<float>(BF.dominanceScore));
    maxLoop = std::max(maxLoop, static_cast<float>(BF.loopDepth));
    maxBetw = std::max(maxBetw, BF.betweenness);
    maxClos = std::max(maxClos, BF.closeness);
    maxCalls = std::max(maxCalls, static_cast<float>(BF.numCalls));
    maxTrans = std::max(maxTrans, static_cast<float>(BF.numTransfers));
    maxArith = std::max(maxArith, static_cast<float>(BF.numArithmetic));
    maxStr = std::max(maxStr, static_cast<float>(BF.numStrings));
    maxConst = std::max(maxConst, static_cast<float>(BF.numConstants));
  }
  
  // 避免除零错误
  maxDom = maxDom == 0 ? 1.0f : maxDom;
  maxLoop = maxLoop == 0 ? 1.0f : maxLoop;
  maxBetw = maxBetw == 0 ? 1.0f : maxBetw;
  maxClos = maxClos == 0 ? 1.0f : maxClos;
  maxCalls = maxCalls == 0 ? 1.0f : maxCalls;
  maxTrans = maxTrans == 0 ? 1.0f : maxTrans;
  maxArith = maxArith == 0 ? 1.0f : maxArith;
  maxStr = maxStr == 0 ? 1.0f : maxStr;
  maxConst = maxConst == 0 ? 1.0f : maxConst;
  
  // 执行归一化并保存归一化值
  for (auto &entry : blockData) {
    auto &BF = entry.second;
    BF.norm_dominance = BF.dominanceScore / maxDom;
    BF.norm_loopDepth = BF.loopDepth / maxLoop;
    BF.norm_betweenness = BF.betweenness / maxBetw;
    BF.norm_closeness = BF.closeness / maxClos;
    BF.norm_calls = BF.numCalls / maxCalls;
    BF.norm_transfers = BF.numTransfers / maxTrans;
    BF.norm_arithmetic = BF.numArithmetic / maxArith;
    BF.norm_strings = BF.numStrings / maxStr;
    BF.norm_constants = BF.numConstants / maxConst;
  }
}

void CriticalBlockPass::computeCriticality(Function &F) {
  for (auto &entry : blockData) {
    auto &BF = entry.second;
    
    BF.criticality = 
      weights.dominance * BF.norm_dominance +
      weights.loopDepth * BF.norm_loopDepth +
      weights.betweenness * BF.norm_betweenness +
      weights.closeness * BF.norm_closeness +
      weights.calls * BF.norm_calls +
      weights.transfers * BF.norm_transfers +
      weights.arithmetic * BF.norm_arithmetic +
      weights.strings * BF.norm_strings +
      weights.constants * BF.norm_constants;
  }
}

std::string getObfuscationRecommendation(const CriticalBlockPass::BlockFeatures& features) {
  std::vector<std::string> recommendations;
  
  if (features.loopDepth > 0) {
    recommendations.push_back("LoopFlattening");
  }
  
  if (features.norm_betweenness > 0.6) {
    recommendations.push_back("OpaquePredicates");
  }
  
  if (features.norm_strings > 0.3) {
    recommendations.push_back("StringEncryption");
  }
  
  if (features.norm_calls > 0.7) {
    recommendations.push_back("APIObfuscation");
  }
  
  if (features.norm_dominance > 0.8) {
    recommendations.push_back("BlockSplitting");
  }
  
  if (features.norm_constants > 0.5) {
    recommendations.push_back("ConstantObfuscation");
  }
  
  if (recommendations.empty()) {
    return "None";
  }
  
  return recommendations[0]; // 只返回最相关的建议
}

void CriticalBlockPass::generateObfuscationPlan(FunctionFeatures &funcData) {
  // 为每个关键块生成混淆建议
  for (auto &block : funcData.criticalBlocks) {
    // 查找块特征
    for (auto &bf : funcData.blocks) {
      if (bf.first == block.first) {
        std::string rec = getObfuscationRecommendation(bf.second);
        funcData.recommendations.push_back(rec);
        break;
      }
    }
  }
}


void CriticalBlockPass::saveModuleData(Module &M) {
  // 创建文件名
  std::string moduleName = M.getName().str();
  if (moduleName.empty()) {
    moduleName = "unknown_module";
  }
  
  // 去除路径，只保留文件名
  size_t pos = moduleName.find_last_of("/\\");
  if (pos != std::string::npos) {
    moduleName = moduleName.substr(pos + 1);
  }
  
  // 移除扩展名
  size_t dotPos = moduleName.find_last_of('.');
  if (dotPos != std::string::npos) {
    moduleName = moduleName.substr(0, dotPos);
  }
  
  std::string fileName = outputDir + moduleName + ".ll.feather.json";
  
  // 创建JSON对象
  json moduleJson;
  
  // 添加模块信息
  moduleJson["module_name"] = moduleName;
  moduleJson["total_functions"] = moduleData.size();
  
  // 添加权重信息
  json weightsJson;
  weightsJson["dominance"] = weights.dominance;
  weightsJson["loop_depth"] = weights.loopDepth;
  weightsJson["betweenness"] = weights.betweenness;
  weightsJson["closeness"] = weights.closeness;
  weightsJson["calls"] = weights.calls;
  weightsJson["transfers"] = weights.transfers;
  weightsJson["arithmetic"] = weights.arithmetic;
  weightsJson["strings"] = weights.strings;
  weightsJson["constants"] = weights.constants;
  moduleJson["weights"] = weightsJson;
  
  // 添加函数数据
  json functionsArray = json::array();
  
  for (auto &funcEntry : moduleData) {
    const FunctionFeatures &funcData = funcEntry.second;
    
    json funcJson;
    funcJson["function_name"] = funcData.functionName;
    funcJson["total_blocks"] = funcData.totalBlocks;
    funcJson["total_instructions"] = funcData.totalInstructions;
    
    // 添加块数据
    json blocksJson = json::object();
    for (auto &block : funcData.blocks) {
      const BlockFeatures &features = block.second;
      
      json blockJson;
      blockJson["dominance_score"] = features.dominanceScore;
      blockJson["loop_depth"] = features.loopDepth;
      blockJson["num_instructions"] = features.numInstructions;
      blockJson["num_calls"] = features.numCalls;
      blockJson["num_transfers"] = features.numTransfers;
      blockJson["num_arithmetic"] = features.numArithmetic;
      blockJson["num_strings"] = features.numStrings;
      blockJson["num_constants"] = features.numConstants;
      blockJson["betweenness"] = features.betweenness;
      blockJson["closeness"] = features.closeness;
      blockJson["criticality"] = features.criticality;
      blockJson["norm_dominance"] = features.norm_dominance;
      blockJson["norm_loop_depth"] = features.norm_loopDepth;
      blockJson["norm_betweenness"] = features.norm_betweenness;
      blockJson["norm_closeness"] = features.norm_closeness;
      blockJson["norm_calls"] = features.norm_calls;
      blockJson["norm_transfers"] = features.norm_transfers;
      blockJson["norm_arithmetic"] = features.norm_arithmetic;
      blockJson["norm_strings"] = features.norm_strings;
      blockJson["norm_constants"] = features.norm_constants;
      
      blocksJson[block.first] = blockJson;
    }
    funcJson["blocks"] = blocksJson;
    
    // 添加控制流边
    json edgesArray = json::array();
    for (const auto &edge : funcData.edges) {
      json edgeJson;
      edgeJson["source"] = edge.source;
      edgeJson["target"] = edge.target;
      edgeJson["type"] = edge.type;
      edgesArray.push_back(edgeJson);
    }
    funcJson["edges"] = edgesArray;
    
    // 添加关键块和建议
    json criticalArray = json::array();
    for (size_t i = 0; i < funcData.criticalBlocks.size(); i++) {
      json criticalJson;
      criticalJson["block_name"] = funcData.criticalBlocks[i].first;
      criticalJson["criticality"] = funcData.criticalBlocks[i].second;
      criticalJson["recommendation"] = funcData.recommendations[i];
      criticalArray.push_back(criticalJson);
    }
    funcJson["critical_blocks"] = criticalArray;
    
    functionsArray.push_back(funcJson);
  }
  
  moduleJson["functions"] = functionsArray;
  
  // 保存到文件
  std::ofstream outFile(fileName);
  if (outFile.is_open()) {
    outFile << moduleJson.dump(4); // 缩进4个空格
    outFile.close();
    errs() << "Saved module data to: " << fileName << "\n";
  } else {
    errs() << "Error: Could not open file for writing: " << fileName << "\n";
  }
}