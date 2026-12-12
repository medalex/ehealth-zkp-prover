import { BadRequestException, Body, Controller, Get, HttpCode, Post, Query } from '@nestjs/common';
import { ProverService } from './prover.service';
import { ProveRequestDto } from './dto/prove-request.dto';

@Controller()
export class ProverController {
  constructor(private readonly proverService: ProverService) {}

  @Get('health')
  health() {
    return { status: 'ok' };
  }

  // The most recent proof runs, newest first (public signals and timing only, see ProofLogEntry).
  @Get('proofs/recent')
  recentProofs(@Query('limit') limit?: string) {
    const take = limit === undefined || limit === '' ? undefined : Number(limit);
    if (take !== undefined && (!Number.isInteger(take) || take < 1)) {
      throw new BadRequestException('limit must be a positive integer');
    }
    return this.proverService.recentProofs(take);
  }

  // Proof generation only. Verification is performed on-chain by the Groth16 verifier
  // contract (ehealth-evm); the prover no longer exposes a /verify endpoint.
  @Post('prove')
  @HttpCode(200)
  prove(@Body() dto: ProveRequestDto) {
    return this.proverService.prove(dto);
  }
}
