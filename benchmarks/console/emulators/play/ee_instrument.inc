        if(m_category==BLOCK_CATEGORY_PS2_EE){
          uint32 op=m_context.m_pMemoryMap->GetInstruction(address);
          if(address==m_begin){
            jitter->PushCst(address);jitter->PushCtx();
            jitter->Call(reinterpret_cast<void*>(&visit),2,Jitter::CJitter::RETURN_VALUE_NONE);
          }
          if((op&0xfc1f07fe)==8 && ((op>>21)&31)!=31 && address>=0x100000 && address<0x4ca000){
            jitter->PushCst(address);jitter->PushCst((op>>21)&31);jitter->PushCtx();
            jitter->Call(reinterpret_cast<void*>(&branch),3,Jitter::CJitter::RETURN_VALUE_NONE);
          }
        }
