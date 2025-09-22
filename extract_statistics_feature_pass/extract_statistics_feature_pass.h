#ifndef CRITICAL_BLOCK_PASS_H
#define CRITICAL_BLOCK_PASS_H

#include "llvm/Pass.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Instructions.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Support/raw_ostream.h"
#include <map>
#include <vector>
#include <algorithm>
#include <queue>
#include <set>
#include <string>
#include <fstream>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

namespace llvm {

class CriticalBlockPass : public ModulePass {
public:
  static char ID;
  CriticalBlockPass() : ModulePass(ID) {}

  bool runOnModule(Module &M) override;
  void getAnalysisUsage(AnalysisUsage &AU) const override;

  struct BlockFeatures {
    // 原始特征值
    unsigned dominanceScore = 0;
    unsigned loopDepth = 0;
    unsigned numInstructions = 0;
    unsigned numCalls = 0;
    unsigned numTransfers = 0;
    unsigned numArithmetic = 0;
    unsigned numStrings = 0;
    unsigned numConstants = 0;
    float betweenness = 0.0f;
    float closeness = 0.0f;
    float criticality = 0.0f;
    
    // 归一化后的值
    float norm_dominance = 0.0f;
    float norm_loopDepth = 0.0f;
    float norm_betweenness = 0.0f;
    float norm_closeness = 0.0f;
    float norm_calls = 0.0f;
    float norm_transfers = 0.0f;
    float norm_arithmetic = 0.0f;
    float norm_strings = 0.0f;
    float norm_constants = 0.0f;
  };
  
  struct FunctionFeatures {
    std::string functionName;
    unsigned totalBlocks;
    unsigned totalInstructions;
    
    // 控制流图结构
    struct CFGEdge {
      std::string source;
      std::string target;
      std::string type; // "direct", "true", "false", "exception", etc.
    };
    
    std::map<std::string, BlockFeatures> blocks; // 基本块特征
    std::vector<CFGEdge> edges; // 控制流边
    std::vector<std::pair<std::string, float>> criticalBlocks; // 关键基本块
    std::vector<std::string> recommendations; // 混淆建议
  };

  // 权重配置
  struct Weights {
    float dominance = 1.2f;
    float loopDepth = 1.0f;
    float betweenness = 1.5f;
    float closeness = 1.3f;
    float calls = 0.9f;
    float transfers = 0.8f;
    float arithmetic = 0.7f;
    float strings = 1.4f;
    float constants = 1.1f;
  };

private:
  void analyzeFunction(Function &F, DominatorTree &DT, LoopInfo &LI);
  void calculateStructuralFeatures(Function &F, DominatorTree &DT, LoopInfo &LI);
  void calculateStatisticalFeatures(BasicBlock &BB);
  void computeCentrality(Function &F);
  void normalizeFeatures(Function &F);
  void computeCriticality(Function &F);
  void generateObfuscationPlan(FunctionFeatures &funcData);
  void buildControlFlowGraph(Function &F, FunctionFeatures &funcData);
  void saveModuleData(Module &M);
  
  // 路径查找函数
  unsigned findShortestPath(BasicBlock *Start, BasicBlock *End);
  unsigned computeAverageDistance(BasicBlock *BB, Function &F);

  std::map<BasicBlock*, BlockFeatures> blockData;
  Weights weights;
  
  // 存储模块所有函数的数据
  std::map<std::string, FunctionFeatures> moduleData;
  
  // 输出目录
  std::string outputDir = "./";
};

} // namespace llvm

#endif // CRITICAL_BLOCK_PASS_H