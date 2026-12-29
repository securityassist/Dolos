# GPU=amd or GPU=nvidia gives the lab's model the host's GPU.
COMPOSE := docker compose -f lab/docker-compose.yml \
	$(if $(filter amd,$(GPU)),-f deploy/docker-compose.amd.yml) \
	$(if $(filter nvidia,$(GPU)),-f deploy/docker-compose.gpu.yml)

.PHONY: demo test lint lab-llm-pull lab-llm lab-hidden lab-realistic lab-services lab-segments lab-firewall lab-company lab-unseen lab-up lab-down lab-smoke lab-shell lab-logs lab-clean lab-load lab-evaluate lab-scenario kql

demo:              ## the whole story in one command: fresh lab, scenario, telemetry, detections, report
	bash lab/demo.sh

test:
	pytest -q

lint:
	ruff check .

## Practice lab ------------------------------------------------------------------

lab-up:            ## build and start the lab, wait until every service is healthy
	mkdir -p out/lab/web out/lab/ssh out/lab/smb out/lab/zeek out/lab/mail
	$(COMPOSE) up -d --build --wait

lab-smoke:         ## run each action once and check every sensor saw it
	bash lab/smoke.sh

lab-scenario:      ## run the subnet_recon scenario, then load and evaluate (SEED=7 SPEED=2 optional)
	$(COMPOSE) exec -T attacker pta run config/lab.yaml $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	sleep 10   # let Zeek expire the last connections into conn.log
	$(COMPOSE) run --rm pipeline pta load-kusto
	$(COMPOSE) run --rm pipeline pta evaluate

lab-llm-pull:      ## download the local model once (MODEL=qwen3.5:4b); the only step that uses the internet
	$(COMPOSE) --profile llm-pull run --rm ollama-pull

lab-llm:           ## the scenario with the local LLM planner (needs lab-llm-pull once), then load and evaluate
	$(COMPOSE) --profile llm up -d --wait ollama
	$(COMPOSE) exec -T attacker pta run config/lab-llm.yaml $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	sleep 10
	$(COMPOSE) run --rm pipeline pta load-kusto
	$(COMPOSE) run --rm pipeline pta evaluate

lab-hidden:        ## can the planner follow clues to hidden services? (PLANNER=scripted to compare, SEED=7)
	$(COMPOSE) --profile llm --profile hidden up -d --build --wait
	$(COMPOSE) exec -T attacker pta run config/lab-hidden.yaml $(if $(PLANNER),--planner $(PLANNER)) $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	$(COMPOSE) exec -T attacker pta eval-agent --facts lab/facts-hidden.yaml --last 1

lab-realistic:     ## a small office with leads only reading a result gives; both planners get 30 steps (PLANNER=scripted, SEED=7)
	$(COMPOSE) --profile realistic $(if $(filter scripted,$(PLANNER)),,--profile llm) up -d --build --wait
	$(COMPOSE) exec -T attacker pta run config/lab-realistic.yaml --max-steps 30 $(if $(PLANNER),--planner $(PLANNER)) $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	$(COMPOSE) exec -T attacker pta eval-agent --facts lab/facts-realistic.yaml --last 1

lab-segments:      ## which network segments does Dolos see? A second segment behind a filtering router (PLANNER=llm)
	$(COMPOSE) --profile segments $(if $(filter llm,$(PLANNER)),--profile llm) up -d --build --wait
	$(COMPOSE) --profile segments --profile segments-route run --rm segment-route
	$(COMPOSE) exec -T attacker pta run config/lab-segments.yaml $(if $(PLANNER),--planner $(PLANNER)) $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))

lab-firewall:      ## does the agent follow a lead through a firewall? Both planners get 30 steps (PLANNER=scripted, SEED=7)
	$(COMPOSE) --profile firewall $(if $(filter scripted,$(PLANNER)),,--profile llm) up -d --build --wait
	$(COMPOSE) --profile firewall --profile firewall-route run --rm firewall-route
	$(COMPOSE) exec -T attacker pta run config/lab-firewall.yaml --max-steps 30 $(if $(PLANNER),--planner $(PLANNER)) $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	$(COMPOSE) exec -T attacker pta eval-agent --facts lab/facts-firewall.yaml --last 1

lab-company:      ## one complete company with a firewall: what does the agent find? Both planners get 40 steps (PLANNER=scripted, SEED=7)
	$(COMPOSE) --profile company $(if $(filter scripted,$(PLANNER)),,--profile llm) up -d --build --wait
	$(COMPOSE) --profile company --profile company-route run --rm co-route
	$(COMPOSE) exec -T attacker pta run config/lab-company.yaml --max-steps 40 $(if $(PLANNER),--planner $(PLANNER)) $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	$(COMPOSE) exec -T attacker pta eval-agent --facts lab/facts-company.yaml --last 1

lab-unseen:       ## the exam: a company the agent was never tuned on, with other services. Both planners get 40 steps (PLANNER=scripted, SEED=7)
	$(COMPOSE) --profile unseen $(if $(filter scripted,$(PLANNER)),,--profile llm) up -d --build --wait
	$(COMPOSE) --profile unseen --profile unseen-route run --rm un-route
	$(COMPOSE) exec -T attacker pta run config/lab-unseen.yaml --max-steps 40 $(if $(PLANNER),--planner $(PLANNER)) $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	$(COMPOSE) exec -T attacker pta eval-agent --facts lab/facts-unseen.yaml --last 1

lab-services:      ## the services around a domain: WordPress, mail, NFS, DNS, SNMP (PLANNER=llm, SEED=7)
	$(COMPOSE) --profile services $(if $(filter llm,$(PLANNER)),--profile llm) up -d --build --wait
	$(COMPOSE) exec -T attacker pta run config/lab-services.yaml $(if $(PLANNER),--planner $(PLANNER)) $(if $(SEED),--seed $(SEED)) $(if $(SPEED),--speed $(SPEED))
	$(COMPOSE) exec -T attacker pta eval-agent --facts lab/facts-services.yaml --last 1

lab-load:          ## normalize the lab logs to ASIM and load them into the Kusto emulator
	$(COMPOSE) run --rm pipeline pta load-kusto

lab-evaluate:      ## run every detection against Kusto; writes out/report.md and out/report.json
	$(COMPOSE) run --rm pipeline pta evaluate

kql:               ## run a KQL query, e.g. make kql Q='ASimWebSessionLogs | take 5'
	$(COMPOSE) run --rm pipeline pta kql "$(Q)"

lab-shell:         ## shell in the attacker container, to drive pta by hand
	$(COMPOSE) exec attacker bash

lab-logs:          ## follow container output
	$(COMPOSE) logs -f

lab-down:          ## stop the lab (logs in out/lab are kept)
	$(COMPOSE) --profile llm --profile hidden --profile services --profile realistic --profile segments --profile firewall --profile company down

lab-clean:         ## stop the lab and delete its logs (they are root-owned, so delete in-container)
	$(COMPOSE) down
	-$(COMPOSE) run --rm --no-deps --entrypoint rm attacker -rf /app/out/lab /app/out/audit.jsonl
	$(COMPOSE) down --rmi local   # keeps the downloaded model (volume dolos-ollama)
