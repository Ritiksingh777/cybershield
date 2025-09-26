// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title CyberShield
 * @dev A comprehensive cybersecurity smart contract for threat detection, incident reporting, and security reputation management
 * @author CyberShield Team
 */
contract CyberShield {
    
    // Events
    event ThreatDetected(address indexed detector, string threatType, uint256 severity, uint256 timestamp);
    event IncidentReported(uint256 indexed incidentId, address indexed reporter, string description, uint256 timestamp);
    event SecurityScoreUpdated(address indexed user, uint256 newScore, uint256 timestamp);
    
    // Structs
    struct SecurityIncident {
        uint256 id;
        address reporter;
        string description;
        string threatType;
        uint256 severity; // 1-10 scale
        uint256 timestamp;
        bool isResolved;
        address resolver;
    }
    
    struct SecurityProfile {
        uint256 securityScore; // 0-1000 scale
        uint256 threatsDetected;
        uint256 incidentsReported;
        uint256 lastActivity;
        bool isVerified;
    }
    
    // State variables
    mapping(address => SecurityProfile) public securityProfiles;
    mapping(uint256 => SecurityIncident) public incidents;
    mapping(string => uint256) public threatCounter;
    
    uint256 private incidentCounter;
    address public owner;
    uint256 public constant MAX_SECURITY_SCORE = 1000;
    uint256 public constant MIN_SEVERITY = 1;
    uint256 public constant MAX_SEVERITY = 10;
    
    // Modifiers
    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner can call this function");
        _;
    }
    
    modifier validSeverity(uint256 _severity) {
        require(_severity >= MIN_SEVERITY && _severity <= MAX_SEVERITY, "Invalid severity level");
        _;
    }
    
    constructor() {
        owner = msg.sender;
        // Initialize owner with maximum security score
        securityProfiles[owner] = SecurityProfile({
            securityScore: MAX_SECURITY_SCORE,
            threatsDetected: 0,
            incidentsReported: 0,
            lastActivity: block.timestamp,
            isVerified: true
        });
    }
    
    /**
     * @dev Core Function 1: Detect and report cybersecurity threats
     * @param _threatType Type of threat detected (e.g., "Malware", "Phishing", "DDoS")
     * @param _severity Severity level from 1-10
     */
    function detectThreat(string memory _threatType, uint256 _severity) 
        external 
        validSeverity(_severity) 
    {
        require(bytes(_threatType).length > 0, "Threat type cannot be empty");
        
        // Update threat counter
        threatCounter[_threatType]++;
        
        // Update user's security profile
        SecurityProfile storage profile = securityProfiles[msg.sender];
        profile.threatsDetected++;
        profile.lastActivity = block.timestamp;
        
        // Increase security score based on threat detection
        uint256 scoreIncrease = _severity * 5; // 5-50 points per detection
        if (profile.securityScore + scoreIncrease <= MAX_SECURITY_SCORE) {
            profile.securityScore += scoreIncrease;
        } else {
            profile.securityScore = MAX_SECURITY_SCORE;
        }
        
        emit ThreatDetected(msg.sender, _threatType, _severity, block.timestamp);
        emit SecurityScoreUpdated(msg.sender, profile.securityScore, block.timestamp);
    }
    
    /**
     * @dev Core Function 2: Report security incidents
     * @param _description Detailed description of the incident
     * @param _threatType Type of threat involved
     * @param _severity Severity level from 1-10
     */
    function reportIncident(
        string memory _description,
        string memory _threatType,
        uint256 _severity
    ) 
        external 
        validSeverity(_severity)
        returns (uint256)
    {
        require(bytes(_description).length > 0, "Description cannot be empty");
        require(bytes(_threatType).length > 0, "Threat type cannot be empty");
        
        incidentCounter++;
        
        incidents[incidentCounter] = SecurityIncident({
            id: incidentCounter,
            reporter: msg.sender,
            description: _description,
            threatType: _threatType,
            severity: _severity,
            timestamp: block.timestamp,
            isResolved: false,
            resolver: address(0)
        });
        
        // Update reporter's profile
        SecurityProfile storage profile = securityProfiles[msg.sender];
        profile.incidentsReported++;
        profile.lastActivity = block.timestamp;
        
        // Reward for reporting incidents
        uint256 scoreIncrease = _severity * 3; // 3-30 points per report
        if (profile.securityScore + scoreIncrease <= MAX_SECURITY_SCORE) {
            profile.securityScore += scoreIncrease;
        } else {
            profile.securityScore = MAX_SECURITY_SCORE;
        }
        
        emit IncidentReported(incidentCounter, msg.sender, _description, block.timestamp);
        emit SecurityScoreUpdated(msg.sender, profile.securityScore, block.timestamp);
        
        return incidentCounter;
    }
    
    /**
     * @dev Core Function 3: Manage security reputation and verification
     * @param _user Address of the user to verify
     */
    function verifySecurityExpert(address _user) external onlyOwner {
        require(_user != address(0), "Invalid user address");
        
        SecurityProfile storage profile = securityProfiles[_user];
        require(profile.securityScore >= 500, "User must have security score of at least 500");
        require(profile.threatsDetected >= 10, "User must have detected at least 10 threats");
        
        profile.isVerified = true;
        profile.securityScore += 100; // Bonus for verification
        
        if (profile.securityScore > MAX_SECURITY_SCORE) {
            profile.securityScore = MAX_SECURITY_SCORE;
        }
        
        emit SecurityScoreUpdated(_user, profile.securityScore, block.timestamp);
    }
    
    // Additional utility functions
    
    /**
     * @dev Resolve a security incident
     * @param _incidentId ID of the incident to resolve
     */
    function resolveIncident(uint256 _incidentId) external {
        require(_incidentId <= incidentCounter && _incidentId > 0, "Invalid incident ID");
        
        SecurityIncident storage incident = incidents[_incidentId];
        require(!incident.isResolved, "Incident already resolved");
        
        // Only verified users or the owner can resolve incidents
        require(
            securityProfiles[msg.sender].isVerified || msg.sender == owner,
            "Only verified security experts can resolve incidents"
        );
        
        incident.isResolved = true;
        incident.resolver = msg.sender;
        
        // Reward resolver
        SecurityProfile storage profile = securityProfiles[msg.sender];
        profile.securityScore += 20;
        if (profile.securityScore > MAX_SECURITY_SCORE) {
            profile.securityScore = MAX_SECURITY_SCORE;
        }
        
        emit SecurityScoreUpdated(msg.sender, profile.securityScore, block.timestamp);
    }
    
    /**
     * @dev Get security statistics
     */
    function getSecurityStats() 
        external 
        view 
        returns (
            uint256 totalIncidents,
            uint256 resolvedIncidents,
            uint256 totalThreatsDetected
        ) 
    {
        uint256 resolved = 0;
        uint256 totalThreats = 0;
        
        for (uint256 i = 1; i <= incidentCounter; i++) {
            if (incidents[i].isResolved) {
                resolved++;
            }
        }
        
        // This is a simplified calculation - in a real implementation,
        // you might want to store this data more efficiently
        return (incidentCounter, resolved, totalThreats);
    }
    
    /**
     * @dev Get user's security profile
     * @param _user Address of the user
     */
    function getSecurityProfile(address _user) 
        external 
        view 
        returns (SecurityProfile memory) 
    {
        return securityProfiles[_user];
    }
    
    /**
     * @dev Get threat statistics for a specific threat type
     * @param _threatType The threat type to query
     */
    function getThreatStats(string memory _threatType) 
        external 
        view 
        returns (uint256) 
    {
        return threatCounter[_threatType];
    }
}
