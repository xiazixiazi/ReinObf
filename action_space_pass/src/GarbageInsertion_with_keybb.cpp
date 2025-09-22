#include "llvm/Pass.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Dominators.h" // 添加支配树分析
#include "llvm/IR/Type.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include <cstdlib>
#include <ctime>
#include <vector>
#include <set>
#include "llvm/IR/NoFolder.h"
#include "llvm/Support/CommandLine.h"

using namespace llvm;

extern cl::opt<std::string> key_block;
extern cl::opt<std::string> func_name;


namespace {
class GarbageCodeInsertion : public FunctionPass {
private:
  AllocaInst* garbageSlots = nullptr;
  const int SLOT_COUNT = 10;
  bool createdSlots = false;
  DominatorTree* DT = nullptr; // 支配树分析

public:
  static char ID;
  GarbageCodeInsertion() : FunctionPass(ID) {
    srand(time(nullptr));
  }

  void getAnalysisUsage(AnalysisUsage &AU) const override {
    AU.addRequired<DominatorTreeWrapperPass>(); // 请求支配树分析
    AU.setPreservesCFG();
  }

  bool runOnFunction(Function &F) override {

    if (F.getName()!=func_name){
        return false;
    }
    if (F.isDeclaration()) return false;
    
    // 获取支配树
    DT = &getAnalysis<DominatorTreeWrapperPass>().getDomTree();
    
    // if (!createdSlots) {
    //   createGarbageSlots(F);
    //   createdSlots = true;
    // }

    bool modified = false;
    for (BasicBlock &BB : F) {
      if(BB.getName()==key_block){
        outs()<<"quanjubiasnliang_____tou"<<"\n";
        modified |= processBasicBlock(BB);
        break;
      }
    }
    
    return modified;
  }

private:
  void createGarbageSlots(Function &F) {
    BasicBlock &entryBB = F.getEntryBlock();
    IRBuilder<> builder(&entryBB, entryBB.getFirstInsertionPt());
    
    ArrayType *arrayType = ArrayType::get(Type::getInt32Ty(F.getContext()), SLOT_COUNT);
    garbageSlots = builder.CreateAlloca(arrayType, nullptr, "garbage.slots");
    garbageSlots->setAlignment(Align(4));
  }

// 辅助函数：创建伪算术指令（加法）
Value* createFakeArithmetic(IRBuilder<NoFolder>& builder, BasicBlock &BB) {
    LLVMContext &context = BB.getContext();
    // 创建两个常量值
    Value* const1 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    Value* const2 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    
    // 创建加法指令
    Value* add = builder.CreateAdd(const1, const2, "fakeadd");
    return add;
}

// 辅助函数：插入依赖的垃圾指令（减法）
void insertDependentGarbage(IRBuilder<NoFolder>& builder, BasicBlock &BB, Value* prevResult) {
    LLVMContext &context = BB.getContext();
    // 创建常量值
    Value* const3 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    
    // 使用前一条指令的结果创建减法
    builder.CreateSub(prevResult, const3, "fakesub");
}

// bool processBasicBlock(BasicBlock &BB) {
//     if (BB.size() == 1 && BB.getTerminator() != nullptr) 
//       return false;

//     bool modified = false;
//     IRBuilder<NoFolder> builder(&BB);
    
//     // 收集有效的插入点（跳过PHI节点和终结指令）
//     std::vector<Instruction*> insertionPoints;
//     for (Instruction &I : BB) {
//       if (!isa<PHINode>(I) && !I.isTerminator()) {
//         insertionPoints.push_back(&I);
//       }
//     }

//     // 随机决定插入多少垃圾指令
//     int insertCount = rand() % (insertionPoints.size() / 5 + 1);
    
//     for (int i = 0; i < insertCount; i++) {
//       if (insertionPoints.empty()) break;
      
//       int idx = rand() % insertionPoints.size();
//       Instruction *insertBefore = insertionPoints[idx];
//       insertionPoints.erase(insertionPoints.begin() + idx);
      
//       builder.SetInsertPoint(insertBefore);
//       insertRandomGarbage(builder, BB, insertBefore); // 传递插入点
//       modified = true;
//     }
    
//     // 确保至少插入两条垃圾指令（加法和减法）
//     if (!modified) {
//       // 尝试在终结指令前插入
//       if (Instruction *term = BB.getTerminator()) {
//         builder.SetInsertPoint(term);
//       } 
//       // 如果找不到终结指令，则在基本块末尾插入
//       else {
//         builder.SetInsertPoint(&BB);
//       }
      
//       // 插入两条垃圾指令：加法和减法
//       Value* fakeValue = createFakeArithmetic(builder, BB);
//       insertDependentGarbage(builder, BB, fakeValue); // 使用第一指令的结果
//       modified = true;
//     }
    
//     return modified;
// }

bool processBasicBlock(BasicBlock &BB) {
    if (BB.size() == 1 && BB.getTerminator() != nullptr) 
        return false;

    bool modified = false;
    IRBuilder<> builder(&BB);
    Module* M = BB.getModule();
    
    // 获取或创建防优化的全局变量
    GlobalVariable* dummyGlobal = getOrCreateDummyGlobal(M);
    
    // 收集有效的插入点
    std::vector<Instruction*> insertionPoints;
    for (Instruction &I : BB) {
        if (!isa<PHINode>(I) && !I.isTerminator()) {
            insertionPoints.push_back(&I);
        }
    }

    // 随机决定插入垃圾指令的数量
    // int insertCount = rand() % (insertionPoints.size() / 5 + 1);
    int insertCount =1;
    for (int i = 0; i < insertCount; i++) {
        if (insertionPoints.empty()) break;
        
        int idx = rand() % insertionPoints.size();
        Instruction* insertBefore = insertionPoints[idx];
        insertionPoints.erase(insertionPoints.begin() + idx);
        
        builder.SetInsertPoint(insertBefore);
        insertVolatileGarbage(builder, dummyGlobal);  // 使用防优化版本
        outs()<<"quanjubiasnliang"<<"\n";
        modified = true;
    }
    
    // 确保至少插入两条防优化的垃圾指令
    if (!modified) {
        if (Instruction* term = BB.getTerminator()) {
            builder.SetInsertPoint(term);
        } else {
            builder.SetInsertPoint(&BB);
        }
        
        // insertVolatileGarbage(builder, dummyGlobal);
        insertVolatileGarbage(builder, dummyGlobal);
        modified = true;
    }
    
    return modified;
}

// 获取或创建防优化的全局变量
GlobalVariable* getOrCreateDummyGlobal(Module* M) {
    const std::string name = "dummy_global_obfuscator";
    if (GlobalVariable* gv = M->getGlobalVariable(name, true)) {
        return gv;
    }
    
    // 创建新的全局变量
    LLVMContext& context = M->getContext();
    GlobalVariable* gv = new GlobalVariable(
        *M,
        Type::getInt32Ty(context),
        false,  // 不是常量
        GlobalValue::InternalLinkage,
        ConstantInt::get(Type::getInt32Ty(context), 0),
        name
    );
    gv->setUnnamedAddr(GlobalValue::UnnamedAddr::None);
    gv->setAlignment(MaybeAlign(4));
    return gv;
}

// 插入防优化的垃圾指令
void insertVolatileGarbage(IRBuilder<>& builder, GlobalVariable* dummyGlobal) {
    LLVMContext& context = builder.getContext();
    
    // 1. 创建随机常量
    Value* const1 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    Value* const2 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    
    // 2. 创建算术运算
    Value* add = builder.CreateAdd(const1, const2, "obfuscated_add");
    
    // 3. 创建volatile存储（关键防优化步骤）
    builder.CreateStore(add, dummyGlobal, true);  // true = volatile
    
    // 4. 创建volatile加载
    LoadInst* load = builder.CreateLoad(Type::getInt32Ty(context), dummyGlobal, "obfuscated_load");
    load->setVolatile(true);
    
    // 5. 创建依赖的算术运算
    Value* const3 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    Value* sub = builder.CreateSub(load, const3, "obfuscated_sub");
    
    // 6. 关键改进：将最终结果存回全局变量
    builder.CreateStore(sub, dummyGlobal, true);  // 确保结果被使用
}

void insertVolatileGarbage_old(IRBuilder<>& builder, GlobalVariable* dummyGlobal) {
    LLVMContext& context = builder.getContext();
    
    // 1. 创建随机常量
    Value* const1 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    Value* const2 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    
    // 2. 创建算术运算
    Value* add = builder.CreateAdd(const1, const2, "obfuscated_add");
    
    // 3. 创建volatile存储（关键防优化步骤）
    builder.CreateStore(add, dummyGlobal, true);  // true = volatile
    
    // 4. 创建volatile加载
    LoadInst* load = builder.CreateLoad(Type::getInt32Ty(context), dummyGlobal, "obfuscated_load");
    load->setVolatile(true);
    
    // 5. 创建依赖的算术运算
    Value* const3 = ConstantInt::get(Type::getInt32Ty(context), rand() % 100 + 1);
    builder.CreateSub(load, const3, "obfuscated_sub");
}


  bool processBasicBlock_old(BasicBlock &BB) {
    if (BB.size() == 1 && BB.getTerminator() != nullptr) 
      return false;

    bool modified = false;
    IRBuilder<NoFolder> builder(&BB);
    
    // 收集有效的插入点（跳过PHI节点和终结指令）
    std::vector<Instruction*> insertionPoints;
    for (Instruction &I : BB) {
      if (!isa<PHINode>(I) && !I.isTerminator()) {
        insertionPoints.push_back(&I);
      }
    }

    // 随机决定插入多少垃圾指令
    int insertCount = rand() % (insertionPoints.size() / 5 + 1);
    
    for (int i = 0; i < insertCount; i++) {
      if (insertionPoints.empty()) {
          break;
      }
      else {
      int idx = rand() % insertionPoints.size();
      Instruction *insertBefore = insertionPoints[idx];
      insertionPoints.erase(insertionPoints.begin() + idx);
      
      builder.SetInsertPoint(insertBefore);
      insertRandomGarbage(builder, BB, insertBefore); // 传递插入点
      modified = true;
      }

    }
    
    return modified;
  }

  // 添加插入点参数
  void insertRandomGarbage(IRBuilder<NoFolder> &builder, BasicBlock &BB, Instruction *insertPoint) {
    int choice = rand() % 4;
    LLVMContext &context = BB.getContext();
    Type *int32Ty = Type::getInt32Ty(context);

    switch (choice) {
      case 0:
        insertIdentityOperation(builder, int32Ty, BB, insertPoint);
        break;
      case 1:
        insertDeadCalculation(builder, int32Ty, BB, insertPoint);
        break;
      case 2:
        insertRedundantLoadStore(builder, int32Ty);
        break;
      case 3:
        insertNopSequence(builder, int32Ty);
        break;
    }
  }

  // 修复1：添加支配检查
  bool canUseValue(Value *V, Instruction *InsertPoint) {
    if (auto *I = dyn_cast<Instruction>(V)) {
      // 检查支配关系
      if (!DT->dominates(I, InsertPoint)) {
        return false;
      }
      
      // 检查是否在同一个基本块且定义在插入点之后
      if (I->getParent() == InsertPoint->getParent()) {
        for (auto it = I->getIterator(); it != InsertPoint->getParent()->end(); ++it) {
          if (&*it == InsertPoint) {
            return true; // I在插入点之前
          }
          if (&*it == I) {
            return false; // I在插入点之后
          }
        }
      }
    }
    return true;
  }

  // 修复2：安全的随机值获取
  Value* getRandomValue(IRBuilder<NoFolder> &builder, Type *ty, BasicBlock &BB, 
                        Instruction *insertPoint) {
    std::vector<Value*> candidates;
    
    // 收集函数参数
    for (Argument &arg : BB.getParent()->args()) {
      if (arg.getType() == ty) {
        candidates.push_back(&arg);
      }
    }

    // 收集支配插入点的值
    for (Instruction &I : BB) {
      if (&I == insertPoint) break; // 只考虑插入点之前的指令
      
      if (I.getType() == ty && !isa<PHINode>(&I)) {
        candidates.push_back(&I);
      }
    }
    
    // 添加全局常量
    candidates.push_back(ConstantInt::get(ty, 0));
    candidates.push_back(ConstantInt::get(ty, 1));
    candidates.push_back(ConstantInt::get(ty, -1));
    candidates.push_back(ConstantInt::get(ty, rand() % 100));

    // 过滤无效值
    std::vector<Value*> validCandidates;
    for (Value *V : candidates) {
      if (canUseValue(V, insertPoint)) {
        validCandidates.push_back(V);
      }
    }

    if (!validCandidates.empty()) {
      return validCandidates[rand() % validCandidates.size()];
    }
    
    // 安全回退：使用常量
    return ConstantInt::get(ty, rand() % 100);
  }

  // 修改函数签名，添加插入点参数
  void insertIdentityOperation(IRBuilder<NoFolder> &builder, Type *ty, BasicBlock &BB, 
                              Instruction *insertPoint) {
    Value *randVal = getRandomValue(builder, ty, BB, insertPoint);
    if (!randVal) return;

    int opType = rand() % 4;
    switch (opType) {
      case 0:
        builder.CreateAdd(randVal, ConstantInt::get(ty, 0), "garbage.add");
        break;
      case 1:
        builder.CreateXor(randVal, randVal, "garbage.xor");
        break;
      case 2:
        builder.CreateMul(randVal, ConstantInt::get(ty, 1), "garbage.mul");
        break;
      case 3:
        builder.CreateAnd(randVal, ConstantInt::get(ty, -1), "garbage.and");
        break;
    }
  }

  void insertDeadCalculation(IRBuilder<NoFolder> &builder, Type *ty, BasicBlock &BB,
                            Instruction *insertPoint) {
    Value *randVal1 = getRandomValue(builder, ty, BB, insertPoint);
    Value *randVal2 = getRandomValue(builder, ty, BB, insertPoint);
    if (!randVal1 || !randVal2) return;

    int opType = rand() % 3;
    Value *result = nullptr;
    
    switch (opType) {
      case 0:
        result = builder.CreateAdd(randVal1, randVal2, "garbage.dead.add");
        break;
      case 1:
        result = builder.CreateSub(randVal1, randVal2, "garbage.dead.sub");
        break;
      case 2:
        result = builder.CreateMul(randVal1, randVal2, "garbage.dead.mul");
        break;
    }
    
    (void)result;
  }

  // // 其余函数保持不变...
  // void insertRedundantLoadStore(IRBuilder<NoFolder> &builder, Type *ty) { /* 同上 */ }
  // void insertNopSequence(IRBuilder<NoFolder> &builder, Type *ty) { /* 同上 */ }
  // 插入冗余加载/存储对
  void insertRedundantLoadStore(IRBuilder<NoFolder> &builder, Type *ty) {
    if (!garbageSlots) return;
    
    // 随机选择内存槽索引
    int slotIndex = rand() % SLOT_COUNT;
    Value *indices[] = {
      ConstantInt::get(ty, 0),
      ConstantInt::get(ty, slotIndex)
    };
    
    // 获取内存槽地址
    Value *slotPtr = builder.CreateInBoundsGEP(
        garbageSlots->getAllocatedType(), 
        garbageSlots, 
        indices,
        "garbage.slot.gep");
    
    // 生成随机值
    Value *randValue = ConstantInt::get(ty, rand() % 100);
    
    // 存储然后立即加载
    builder.CreateStore(randValue, slotPtr);
    builder.CreateLoad(ty, slotPtr, "garbage.redundant.load");
  }

  // 插入NOP序列
  void insertNopSequence(IRBuilder<NoFolder> &builder, Type *ty) {
    // 基本NOP: add 0, 0
    Value *nop = builder.CreateAdd(
      ConstantInt::get(ty, 0),
      ConstantInt::get(ty, 0),
      "garbage.nop");
    (void)nop; // 抑制未使用变量警告
    
    // 30%概率插入额外的NOP
    if (rand() % 100 < 30) {
      Value *nop2 = builder.CreateOr(
        ConstantInt::get(ty, 0),
        ConstantInt::get(ty, 0),
        "garbage.nop2");
      (void)nop2;
    }
  }

  // 获取随机值（现有值或新常量）
  Value* getRandomValue(IRBuilder<NoFolder> &builder, Type *ty, BasicBlock &BB) {
    // 50%概率使用现有值
    if (rand() % 100 < 50) {
      std::vector<Value*> candidates;
      
      // 收集所有兼容类型的值
      for (Instruction &I : BB) {
        if (I.getType() == ty && !isa<PHINode>(I)) {
          candidates.push_back(&I);
        }
      }
      
      // 包括函数参数
      for (Argument &arg : BB.getParent()->args()) {
        if (arg.getType() == ty) {
          candidates.push_back(&arg);
        }
      }
      
      if (!candidates.empty()) {
        return candidates[rand() % candidates.size()];
      }
    }
    
    // 生成随机常量
    return ConstantInt::get(ty, rand() % 100);
  }
};

char GarbageCodeInsertion::ID = 0;
static RegisterPass<GarbageCodeInsertion> X(
  "garbage-insert", 
  "Insert garbage code instructions",
  false,
  false
);
}