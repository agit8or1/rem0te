import { Module } from '@nestjs/common';
import { AgentRemovalController } from './agent-removal.controller';
import { AgentRemovalService } from './agent-removal.service';

/** Removing the agent from the console (0.250, §251). ActionsService and SignerClient come from the global ActionsModule. */
@Module({
  controllers: [AgentRemovalController],
  providers: [AgentRemovalService],
})
export class AgentRemovalModule {}
